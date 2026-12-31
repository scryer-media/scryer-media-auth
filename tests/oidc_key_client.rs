#![allow(clippy::unwrap_used, clippy::expect_used)]

// Sign-in as a client that proves itself with a key, at a provider that
// issues no access token.

mod support;

use std::collections::HashMap;
use std::time::SystemTime;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use scryer_media_auth::client::{self, ClientAuthMethod, ClientConfig};
use scryer_media_auth::oidc::claims::GroupsClaim;
use scryer_media_auth::oidc::{
    KeyClientSettings, KeySignIn, OidcKeyClient, PendingSignIn, Renewal, RenewalOutcome,
    SignInOptions,
};
use scryer_media_auth::{
    ClientKey, Endpoint, Error, HttpRequest, ProviderErrorCode, RequestBody, Secret, TransportError,
};
use serde_json::{Value, json};
use support::*;

const CODE: &str = "authorization-code-0001";
const FIRST_TOKEN: &str = "refresh-token-0001";
const SECOND_TOKEN: &str = "refresh-token-0002";
const REVOKE: &str = "/revoke";

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
    .into_bytes()
}

// An Ed25519 key of the provider, with a key id.
struct EdKey {
    kid: &'static str,
    pair: Ed25519KeyPair,
}

impl EdKey {
    fn new(kid: &'static str) -> Self {
        Self {
            kid,
            pair: Ed25519KeyPair::generate().unwrap(),
        }
    }

    fn jwk(&self) -> Value {
        json!({
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": self.kid,
            "x": b64(self.pair.public_key().as_ref()),
        })
    }

    fn sign(&self, claims: &Value) -> String {
        jws(
            &json!({"alg": "EdDSA", "typ": "JWT", "kid": self.kid}),
            claims,
            |input| self.pair.sign(input).as_ref().to_vec(),
        )
    }
}

// The provider, its key, and the client under test.
struct Setup {
    idp: Idp,
    key: EdKey,
    client: OidcKeyClient,
    client_public_key: Vec<u8>,
    random: CountingRandom,
}

fn discovery(idp: &Idp) -> Value {
    json!({
        "issuer": idp.issuer,
        "authorization_endpoint": idp.url("/authorize"),
        "token_endpoint": idp.url("/token"),
        "jwks_uri": idp.url("/jwks"),
        "revocation_endpoint": idp.url(REVOKE),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
    })
}

impl Setup {
    fn bare() -> Self {
        let idp = Idp::start();
        let pair = Ed25519KeyPair::generate().unwrap();
        let file = pem("PRIVATE KEY", pair.to_pkcs8v1().unwrap().as_ref());
        let client = OidcKeyClient::new(KeyClientSettings {
            issuer: idp.issuer.clone(),
            client_id: CLIENT_ID.into(),
            client_key: ClientKey::from_pkcs8_pem(&file).unwrap(),
            extra_scopes: vec![],
        })
        .unwrap();
        Self {
            idp,
            key: EdKey::new("ed-1"),
            client,
            client_public_key: pair.public_key().as_ref().to_vec(),
            random: CountingRandom::default(),
        }
    }

    fn ready() -> Self {
        let setup = Self::bare();
        setup.idp.mount_discovery(discovery(&setup.idp));
        setup.idp.on(
            Method::Get,
            "/jwks",
            Reply::json(200, json!({"keys": [setup.key.jwk()]})),
        );
        setup
    }

    fn claims(&self, nonce: Option<&str>) -> Value {
        let mut claims = json!({
            "iss": self.idp.issuer, "aud": CLIENT_ID, "sub": SUBJECT,
            "iat": now_secs(), "exp": now_secs() + 600, "auth_time": now_secs() - 5,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        claims
    }

    fn answers(&self, id_token: &str, refresh_token: &str) {
        self.idp.once(
            Method::Post,
            "/token",
            Reply::json(
                200,
                json!({"id_token": id_token, "refresh_token": refresh_token, "expires_in": 600}),
            ),
        );
    }

    fn refuses(&self, route: &str, status: u16, error: &str) {
        self.idp.once(
            Method::Post,
            route,
            Reply::json(status, json!({"error": error, "error_description": "text"})),
        );
    }

    async fn start(&self) -> PendingSignIn {
        self.client
            .start_sign_in(
                &*self.idp.http,
                REDIRECT_URI,
                SignInOptions::default(),
                &self.random,
                now(),
            )
            .await
            .unwrap()
            .pending
    }

    async fn finish(&self, pending: &PendingSignIn) -> Result<KeySignIn, Error> {
        let callback = [
            ("code".to_string(), CODE.to_string()),
            ("state".to_string(), pending.state.expose().to_string()),
        ];
        self.client
            .finish_sign_in(&*self.idp.http, &callback, pending, &self.random, now())
            .await
    }

    // A sign-in whose ID token `edit` changed and `key` signed.
    async fn sign_in_with(
        &self,
        key: &EdKey,
        edit: impl FnOnce(&mut Value),
    ) -> Result<KeySignIn, Error> {
        let pending = self.start().await;
        let mut claims = self.claims(Some(pending.nonce.expose()));
        edit(&mut claims);
        self.answers(&key.sign(&claims), FIRST_TOKEN);
        self.finish(&pending).await
    }

    async fn renew_at(
        &self,
        refresh_token: &str,
        nonce: Option<&str>,
        now: SystemTime,
    ) -> Result<RenewalOutcome, Error> {
        let nonce = nonce.map(Secret::new);
        self.client
            .renew(
                &*self.idp.http,
                &Renewal {
                    refresh_token: &Secret::new(refresh_token),
                    subject: SUBJECT,
                    nonce: nonce.as_ref(),
                },
                &self.random,
                now,
            )
            .await
    }

    async fn renew(&self) -> Result<RenewalOutcome, Error> {
        self.renew_at(FIRST_TOKEN, None, now()).await
    }

    async fn end(&self) -> Result<(), Error> {
        self.client
            .end_sign_in(
                &*self.idp.http,
                &Secret::new(FIRST_TOKEN),
                &self.random,
                now(),
            )
            .await
    }

    // Checks a request's assertion with the public key alone and returns its
    // `jti`.
    fn check_assertion(&self, form: &HashMap<String, String>) -> String {
        assert_eq!(
            form["client_assertion_type"],
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
        assert!(!form.contains_key("client_secret"));
        let (input, signature) = form["client_assertion"].rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&ED25519, &self.client_public_key)
            .verify(
                input.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .unwrap();
        let (header, claims) = input.split_once('.').unwrap();
        let read = |part: &str| -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
        };
        assert_eq!(read(header), json!({"alg": "EdDSA", "typ": "JWT"}));
        let claims = read(claims);
        assert_eq!(claims["iss"], CLIENT_ID);
        assert_eq!(claims["sub"], CLIENT_ID);
        assert_eq!(claims["aud"], json!(self.idp.issuer));
        assert_eq!(claims["iat"], now_secs());
        let lifetime = claims["exp"].as_i64().unwrap() - now_secs();
        assert!((1..=300).contains(&lifetime), "{lifetime}");
        claims["jti"].as_str().unwrap().to_string()
    }
}

fn form_of(request: &HttpRequest) -> HashMap<String, String> {
    match &request.body {
        RequestBody::Form(form) => url::form_urlencoded::parse(form.expose().as_bytes())
            .into_owned()
            .collect(),
        RequestBody::None | RequestBody::Json(_) => panic!("a form was expected"),
    }
}

fn renewed(outcome: RenewalOutcome) -> KeySignIn {
    match outcome {
        RenewalOutcome::Renewed(sign_in) => *sign_in,
        other => panic!("a renewal was expected: {other:?}"),
    }
}

fn unavailable(outcome: RenewalOutcome) -> (Error, Option<Secret>) {
    match outcome {
        RenewalOutcome::Unavailable {
            cause,
            refresh_token,
        } => (cause, refresh_token),
        other => panic!("no answer was expected: {other:?}"),
    }
}

#[test]
fn a_key_file_is_read_or_refused_by_what_it_holds() {
    let pair = Ed25519KeyPair::generate().unwrap();
    for der in [pair.to_pkcs8v1().unwrap(), pair.to_pkcs8().unwrap()] {
        let file = pem("PRIVATE KEY", der.as_ref());
        let key = ClientKey::from_pkcs8_pem(&file).unwrap();
        assert_eq!(key.public_key(), pair.public_key().as_ref());
        assert_eq!(format!("{key:?}"), "ClientKey(<redacted>)");
    }

    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let other = other.to_pkcs8v1().unwrap();
    assert_eq!(
        ClientKey::from_pkcs8_pem(&pem("PRIVATE KEY", other.as_ref())).unwrap_err(),
        Error::ClientKeyUnsupported
    );

    let der = pair.to_pkcs8v1().unwrap();
    let der = der.as_ref();
    let file = pem("PRIVATE KEY", der);
    for bad in [
        Vec::new(),
        der.to_vec(),
        pem("PUBLIC KEY", der),
        pem("ENCRYPTED PRIVATE KEY", der),
        pem("PRIVATE KEY", &der[..der.len() - 1]),
        pem("PRIVATE KEY", &[]),
        pem("PRIVATE KEY", &[0x30, 0xff, 0x01]),
        [file.clone(), file.clone()].concat(),
        file[..file.len() / 2].to_vec(),
        vec![b' '; 64 * 1024],
    ] {
        assert_eq!(
            ClientKey::from_pkcs8_pem(&bad).unwrap_err(),
            Error::ClientKeyInvalid
        );
    }
}

#[tokio::test]
async fn a_sign_in_needs_no_access_token() {
    let setup = Setup::ready();
    let start = setup
        .client
        .start_sign_in(
            &*setup.idp.http,
            REDIRECT_URI,
            SignInOptions::default(),
            &setup.random,
            now(),
        )
        .await
        .unwrap();
    let query: HashMap<String, String> = start.url.query_pairs().into_owned().collect();
    assert_eq!(query["scope"], "openid");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["nonce"], start.pending.nonce.expose());

    let mut claims = setup.claims(Some(start.pending.nonce.expose()));
    claims["amr"] = json!(["mfa"]);
    let id_token = setup.key.sign(&claims);
    setup.answers(&id_token, FIRST_TOKEN);
    let sign_in = setup.finish(&start.pending).await.unwrap();
    assert_eq!(sign_in.identity.issuer, setup.idp.issuer);
    assert_eq!(sign_in.identity.subject, SUBJECT);
    assert_eq!(sign_in.identity.auth_time, Some(now_secs() - 5));
    assert_eq!(sign_in.identity.groups, GroupsClaim::Absent);
    assert_eq!(sign_in.claims.expires_at, now_secs() + 600);
    assert_eq!(sign_in.claims.claims["amr"], json!(["mfa"]));
    assert_eq!(sign_in.id_token.expose(), id_token);
    assert_eq!(sign_in.refresh_token.expose(), FIRST_TOKEN);
    assert_eq!(sign_in.expires_in, Some(600));
    let debug = format!("{sign_in:?}");
    assert!(!debug.contains(FIRST_TOKEN) && !debug.contains(&id_token));

    let requests = setup.idp.requests_at("/token");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].authorization.is_none());
    let form = form_of(&requests[0]);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], CODE);
    assert_eq!(form["redirect_uri"], REDIRECT_URI);
    assert_eq!(form["code_verifier"], start.pending.code_verifier.expose());
    setup.check_assertion(&form);
}

#[tokio::test]
async fn an_exchange_without_both_tokens_is_refused() {
    let setup = Setup::ready();
    let pending = setup.start().await;
    let id_token = setup.key.sign(&setup.claims(Some(pending.nonce.expose())));
    for body in [
        json!({"refresh_token": FIRST_TOKEN, "expires_in": 600}),
        json!({"id_token": "", "refresh_token": FIRST_TOKEN}),
        json!({"id_token": id_token, "expires_in": 600}),
    ] {
        setup
            .idp
            .once(Method::Post, "/token", Reply::json(200, body));
        assert_eq!(
            setup.finish(&pending).await.unwrap_err(),
            Error::TokenResponseInvalid
        );
    }
}

#[tokio::test]
async fn a_refused_exchange_is_typed() {
    let setup = Setup::ready();
    let pending = setup.start().await;
    setup.refuses("/token", 401, "invalid_client");
    assert_eq!(
        setup.finish(&pending).await.unwrap_err(),
        Error::ClientRejected {
            endpoint: Endpoint::Token
        }
    );
    setup.refuses("/token", 400, "invalid_grant");
    assert_eq!(
        setup.finish(&pending).await.unwrap_err(),
        Error::TokenRequestRefused {
            code: ProviderErrorCode::InvalidGrant,
            status: 400,
            description: Some("text".into()),
        }
    );
}

#[tokio::test]
async fn an_id_token_that_fails_a_check_signs_nobody_in() {
    let edits: [(&dyn Fn(&mut Value), Error); 5] = [
        (
            &|claims| claims["aud"] = "another-client".into(),
            Error::TokenAudienceMismatch,
        ),
        (
            &|claims| claims["iss"] = "https://other.example.test".into(),
            Error::TokenIssuerMismatch,
        ),
        (
            &|claims| claims["exp"] = (now_secs() - 60).into(),
            Error::TokenExpired,
        ),
        (
            &|claims| claims["nonce"] = "another-nonce".into(),
            Error::NonceMismatch,
        ),
        (
            &|claims| {
                claims.as_object_mut().unwrap().remove("nonce");
            },
            Error::TokenClaimMissing {
                claim: scryer_media_auth::error::TokenClaim::Nonce,
            },
        ),
    ];
    for (edit, expected) in edits {
        let setup = Setup::ready();
        assert_eq!(
            setup.sign_in_with(&setup.key, edit).await.unwrap_err(),
            expected
        );
    }

    // Another key under the published key's id.
    let setup = Setup::ready();
    assert_eq!(
        setup
            .sign_in_with(&EdKey::new("ed-1"), |_| {})
            .await
            .unwrap_err(),
        Error::TokenSignatureInvalid
    );
}

#[tokio::test]
async fn a_renewal_replaces_both_tokens() {
    let setup = Setup::ready();
    let id_token = setup.key.sign(&setup.claims(None));
    setup.answers(&id_token, SECOND_TOKEN);
    let first = renewed(setup.renew().await.unwrap());
    assert_eq!(first.id_token.expose(), id_token);
    assert_eq!(first.refresh_token.expose(), SECOND_TOKEN);
    assert_eq!(first.identity.subject, SUBJECT);

    // An answer without a refresh token leaves the one sent in use.
    setup.idp.once(
        Method::Post,
        "/token",
        Reply::json(200, json!({"id_token": id_token})),
    );
    let second = renewed(setup.renew_at(SECOND_TOKEN, None, now()).await.unwrap());
    assert_eq!(second.refresh_token.expose(), SECOND_TOKEN);

    let forms: Vec<_> = setup
        .idp
        .requests_at("/token")
        .iter()
        .map(form_of)
        .collect();
    assert_eq!(forms.len(), 2);
    assert_eq!(forms[0]["grant_type"], "refresh_token");
    assert_eq!(forms[0]["refresh_token"], FIRST_TOKEN);
    assert_eq!(forms[1]["refresh_token"], SECOND_TOKEN);
    // Every request is signed anew.
    assert_ne!(
        setup.check_assertion(&forms[0]),
        setup.check_assertion(&forms[1])
    );
}

#[tokio::test]
async fn only_invalid_grant_ends_a_sign_in() {
    let setup = Setup::ready();
    setup.refuses("/token", 400, "invalid_grant");
    assert!(matches!(
        setup.renew().await.unwrap(),
        RenewalOutcome::Ended
    ));

    // The same words from something that is not answering for the grant.
    setup.refuses("/token", 502, "invalid_grant");
    let (cause, _) = unavailable(setup.renew().await.unwrap());
    assert_eq!(
        cause,
        Error::ProviderHttpStatus {
            endpoint: Endpoint::Token,
            status: 502
        }
    );
}

#[tokio::test]
async fn a_renewal_without_an_answer_keeps_the_sign_in() {
    let setup = Setup::ready();
    let endpoint = Endpoint::Token;
    let cases = [
        (
            Reply::json(503, json!({"error": "temporarily_unavailable"})),
            Error::ProviderHttpStatus {
                endpoint,
                status: 503,
            },
        ),
        (
            Reply::json(400, json!({"error": "temporarily_unavailable"})),
            Error::TokenRequestRefused {
                code: ProviderErrorCode::TemporarilyUnavailable,
                status: 400,
                description: None,
            },
        ),
        (
            Reply::Fail(TransportError::Unreachable),
            Error::ProviderUnreachable { endpoint },
        ),
        (
            Reply::Fail(TransportError::Timeout),
            Error::ProviderTimeout { endpoint },
        ),
        (
            Reply::text(200, "<html>maintenance</html>"),
            Error::ResponseMalformed { endpoint },
        ),
    ];
    for (reply, expected) in cases {
        setup.idp.once(Method::Post, "/token", reply);
        let (cause, refresh_token) = unavailable(setup.renew().await.unwrap());
        assert_eq!(cause, expected);
        assert!(refresh_token.is_none());
    }
}

#[tokio::test]
async fn an_outage_is_met_before_the_refresh_token_is_spent() {
    let setup = Setup::bare();
    setup.idp.on(
        Method::Get,
        DISCOVERY,
        Reply::Fail(TransportError::Unreachable),
    );
    let (cause, _) = unavailable(setup.renew().await.unwrap());
    assert_eq!(cause.endpoint(), Some(Endpoint::Discovery));

    let setup = Setup::bare();
    setup.idp.mount_discovery(discovery(&setup.idp));
    setup
        .idp
        .on(Method::Get, "/jwks", Reply::Fail(TransportError::Timeout));
    let (cause, _) = unavailable(setup.renew().await.unwrap());
    assert_eq!(cause.endpoint(), Some(Endpoint::Jwks));
    assert_eq!(setup.idp.requests_to("/token"), 0);
}

// The provider signs with a key made since the key set was read, and that set
// cannot be read again.
#[tokio::test]
async fn a_replaced_refresh_token_survives_a_failed_key_refresh() {
    let setup = Setup::bare();
    setup.idp.mount_discovery(discovery(&setup.idp));
    setup.idp.once(
        Method::Get,
        "/jwks",
        Reply::json(200, json!({"keys": [EdKey::new("ed-0").jwk()]})),
    );
    setup.idp.on(
        Method::Get,
        "/jwks",
        Reply::Fail(TransportError::Unreachable),
    );
    setup.client.check(&*setup.idp.http, now()).await.unwrap();

    setup.answers(&setup.key.sign(&setup.claims(None)), SECOND_TOKEN);
    let outcome = setup.renew_at(FIRST_TOKEN, None, at(120)).await.unwrap();
    assert!(!format!("{outcome:?}").contains(SECOND_TOKEN));
    let (cause, refresh_token) = unavailable(outcome);
    assert_eq!(cause.endpoint(), Some(Endpoint::Jwks));
    assert_eq!(refresh_token.unwrap().expose(), SECOND_TOKEN);
}

#[tokio::test]
async fn a_renewal_that_cannot_be_trusted_is_an_error() {
    let setup = Setup::ready();
    setup.refuses("/token", 401, "invalid_client");
    assert_eq!(
        setup.renew().await.unwrap_err(),
        Error::ClientRejected {
            endpoint: Endpoint::Token
        }
    );

    let mut other = setup.claims(None);
    other["sub"] = "subject-0002".into();
    setup.answers(&setup.key.sign(&other), SECOND_TOKEN);
    assert_eq!(
        setup.renew().await.unwrap_err(),
        Error::TokenClaimInvalid {
            claim: scryer_media_auth::error::TokenClaim::Sub
        }
    );

    setup.answers(&EdKey::new("ed-1").sign(&setup.claims(None)), SECOND_TOKEN);
    assert_eq!(
        setup.renew().await.unwrap_err(),
        Error::TokenSignatureInvalid
    );
}

#[tokio::test]
async fn a_nonce_in_a_renewal_must_be_the_first_one() {
    let setup = Setup::ready();
    let id_token = setup.key.sign(&setup.claims(Some("nonce-0001")));
    for (kept, accepted) in [
        (Some("nonce-0001"), true),
        (Some("nonce-0002"), false),
        (None, false),
    ] {
        setup.answers(&id_token, SECOND_TOKEN);
        match setup.renew_at(FIRST_TOKEN, kept, now()).await {
            Ok(outcome) => {
                renewed(outcome);
                assert!(accepted);
            }
            Err(error) => {
                assert_eq!(error, Error::NonceMismatch);
                assert!(!accepted);
            }
        }
    }
}

#[tokio::test]
async fn a_sign_in_is_ended_at_the_revocation_endpoint() {
    let setup = Setup::ready();
    for status in [200, 204] {
        setup
            .idp
            .once(Method::Post, REVOKE, Reply::text(status, ""));
        setup.end().await.unwrap();
    }
    let form = form_of(&setup.idp.requests_at(REVOKE)[0]);
    assert_eq!(form["token"], FIRST_TOKEN);
    setup.check_assertion(&form);

    setup.refuses(REVOKE, 401, "invalid_client");
    assert_eq!(
        setup.end().await.unwrap_err(),
        Error::ClientRejected {
            endpoint: Endpoint::Revocation
        }
    );
    setup.refuses(REVOKE, 503, "temporarily_unavailable");
    assert_eq!(
        setup.end().await.unwrap_err(),
        Error::ProviderHttpStatus {
            endpoint: Endpoint::Revocation,
            status: 503
        }
    );

    let setup = Setup::bare();
    let mut document = discovery(&setup.idp);
    document
        .as_object_mut()
        .unwrap()
        .remove("revocation_endpoint");
    setup.idp.mount_discovery(document);
    assert_eq!(
        setup.end().await.unwrap_err(),
        Error::EndpointNotOffered {
            endpoint: Endpoint::Revocation
        }
    );
}

// The calls that expect an access token hold no key, so they send nothing.
#[tokio::test]
async fn the_plain_exchange_refuses_a_server_that_needs_a_key() {
    let setup = Setup::ready();
    let server = setup
        .client
        .metadata(&*setup.idp.http, now())
        .await
        .unwrap()
        .authorization_server();
    assert_eq!(server.auth_method, ClientAuthMethod::PrivateKeyJwt);
    let config = ClientConfig::public(CLIENT_ID, REDIRECT_URI).unwrap();
    assert_eq!(
        client::refresh(
            &*setup.idp.http,
            &server,
            &config,
            &Secret::new(FIRST_TOKEN)
        )
        .await
        .unwrap_err(),
        Error::ClientKeyInvalid
    );
    assert_eq!(setup.idp.requests_to("/token"), 0);
}

// A server runs these on a runtime that moves work between threads.
#[test]
fn every_call_can_be_spawned() {
    fn sendable<T: Send>(_: T) {}
    let setup = Setup::bare();
    let http = &*setup.idp.http;
    let secret = Secret::new(FIRST_TOKEN);
    let provider = setup.idp.provider();
    sendable(setup.start());
    sendable(provider.start_sign_in(now()));
    sendable(setup.renew());
    sendable(setup.end());
    sendable(
        setup
            .client
            .end_sign_in(http, &secret, &setup.random, now()),
    );
}

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, PqdsaKeyPair};
use base64::Engine as _;
use scryer_media_auth::Error;
use scryer_media_auth::Secret;
use scryer_media_auth::oidc::keys::SigningAlgorithm;
use scryer_media_auth::oidc::token::{IdTokenClaims, IdTokenExpectations};
use serde_json::{Value, json};
use support::*;

const NONCE: &str = "nonce-value-0001";

// A provider announcing every allowed algorithm, publishing `keys`.
fn provider_with(keys: Vec<Value>) -> Idp {
    let idp = Idp::start();
    let mut document = idp.discovery();
    document["id_token_signing_alg_values_supported"] =
        json!(["RS256", "PS256", "ES256", "ES384", "EdDSA"]);
    idp.mount_discovery(document);
    idp.on(
        Method::Get,
        "/jwks",
        Reply::json(200, json!({ "keys": keys })),
    );
    idp
}

async fn verify(idp: &Idp, token: &str) -> Result<IdTokenClaims, Error> {
    let nonce = Secret::new(NONCE);
    idp.provider()
        .verify_id_token(
            token,
            &IdTokenExpectations {
                nonce: &nonce,
                access_token: None,
                max_age: None,
                min_auth_time: None,
            },
            now(),
        )
        .await
}

fn rsa_jwk(pair: &aws_lc_rs::rsa::KeyPair, kid: &str, alg: Option<&str>) -> Value {
    let public = pair.public_key();
    let mut jwk = json!({
        "kty": "RSA", "use": "sig", "kid": kid,
        "n": b64(public.modulus().big_endian_without_leading_zero()),
        "e": b64(public.exponent().big_endian_without_leading_zero()),
    });
    if let Some(alg) = alg {
        jwk["alg"] = alg.into();
    }
    jwk
}

fn pss_token(pair: &aws_lc_rs::rsa::KeyPair, kid: &str, claims: &Value) -> String {
    jws(&json!({"alg": "PS256", "kid": kid}), claims, |input| {
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign_digest(
            &signature::RSA_PSS_SHA256,
            &digest::digest(&digest::SHA256, input),
            &mut signature,
        )
        .unwrap();
        signature
    })
}

#[tokio::test]
async fn a_key_bound_to_rs256_does_not_verify_ps256() {
    let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();

    let bound = provider_with(vec![rsa_jwk(&pair, "rsa-1", Some("RS256"))]);
    let token = pss_token(&pair, "rsa-1", &bound.id_claims(NONCE));
    assert_eq!(verify(&bound, &token).await.unwrap_err(), Error::KeyUnknown);

    // The same key without an alg binding verifies the same kind of token.
    let unbound = provider_with(vec![rsa_jwk(&pair, "rsa-1", None)]);
    let token = pss_token(&pair, "rsa-1", &unbound.id_claims(NONCE));
    verify(&unbound, &token).await.unwrap();
}

// RFC 8725 section 2.1: a public key taken for an HMAC secret would let anyone
// who has read the provider's keys sign tokens.
#[tokio::test]
async fn hmac_keyed_with_the_providers_rsa_public_key_is_refused() {
    let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let spki: aws_lc_rs::encoding::PublicKeyX509Der = pair.public_key().as_der().unwrap();
    let pkcs1 = pair.public_key().as_ref();
    let pem = |label: &str, der: &[u8]| {
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
        .into_bytes()
    };

    let idp = Idp::start();
    let mut document = idp.discovery();
    document["id_token_signing_alg_values_supported"] = json!(["RS256", "HS256"]);
    idp.mount_discovery(document);
    idp.on(
        Method::Get,
        "/jwks",
        Reply::json(200, json!({ "keys": [rsa_jwk(&pair, "rsa-1", None)] })),
    );
    let claims = idp.id_claims(NONCE);
    let spki_pem = pem("PUBLIC KEY", spki.as_ref());
    for secret in [
        spki.as_ref().to_vec(),
        pkcs1.to_vec(),
        spki_pem.trim_ascii_end().to_vec(),
        spki_pem,
        pem("RSA PUBLIC KEY", pkcs1),
    ] {
        for header in [
            json!({"alg": "HS256", "kid": "rsa-1"}),
            json!({"alg": "HS256"}),
        ] {
            let token = jws(&header, &claims, |input| hs256(&secret, input));
            assert_eq!(
                verify(&idp, &token).await.unwrap_err(),
                Error::TokenAlgorithmRejected
            );
        }
    }
    // Refused by the header alone: the provider's keys were never asked for.
    assert_eq!(idp.requests_to("/jwks"), 0);

    // The same key pair, used as the provider would, verifies.
    let token = jws(&json!({"alg": "RS256", "kid": "rsa-1"}), &claims, |input| {
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign_digest(
            &signature::RSA_PKCS1_SHA256,
            &digest::digest(&digest::SHA256, input),
            &mut signature,
        )
        .unwrap();
        signature
    });
    verify(&idp, &token).await.unwrap();
}

#[tokio::test]
async fn an_es384_token_verifies() {
    let pair = EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let point = pair.public_key().as_ref();
    assert_eq!(point.len(), 97);
    let idp = provider_with(vec![json!({
        "kty": "EC", "crv": "P-384", "use": "sig", "alg": "ES384", "kid": "p384",
        "x": b64(&point[1..49]), "y": b64(&point[49..97]),
    })]);
    let claims = idp.id_claims(NONCE);
    let token = jws(&json!({"alg": "ES384", "kid": "p384"}), &claims, |input| {
        pair.sign_digest(&digest::digest(&digest::SHA384, input))
            .unwrap()
            .as_ref()
            .to_vec()
    });
    verify(&idp, &token).await.unwrap();
    // Labelled ES256, the same signature is not accepted.
    let relabelled = jws(&json!({"alg": "ES256", "kid": "p384"}), &claims, |input| {
        pair.sign_digest(&digest::digest(&digest::SHA384, input))
            .unwrap()
            .as_ref()
            .to_vec()
    });
    assert_eq!(
        verify(&idp, &relabelled).await.unwrap_err(),
        Error::KeyUnknown
    );
}

#[tokio::test]
async fn an_eddsa_token_verifies() {
    let pair = Ed25519KeyPair::generate().unwrap();
    let idp = provider_with(vec![json!({
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "ed",
        "x": b64(pair.public_key().as_ref()),
    })]);
    let claims = idp.id_claims(NONCE);
    let token = jws(&json!({"alg": "EdDSA", "kid": "ed"}), &claims, |input| {
        pair.sign(input).as_ref().to_vec()
    });
    verify(&idp, &token).await.unwrap();
    let other = Ed25519KeyPair::generate().unwrap();
    let forged = jws(&json!({"alg": "EdDSA", "kid": "ed"}), &claims, |input| {
        other.sign(input).as_ref().to_vec()
    });
    assert_eq!(
        verify(&idp, &forged).await.unwrap_err(),
        Error::TokenSignatureInvalid
    );
}

// A provider announcing only ML-DSA-65, publishing `keys`.
fn ml_dsa_provider(keys: Vec<Value>) -> Idp {
    provider_announcing(json!(["ML-DSA-65"]), keys)
}

fn provider_announcing(algorithms: Value, keys: Vec<Value>) -> Idp {
    let idp = Idp::start();
    let mut document = idp.discovery();
    document["id_token_signing_alg_values_supported"] = algorithms;
    idp.mount_discovery(document);
    idp.on(
        Method::Get,
        "/jwks",
        Reply::json(200, json!({ "keys": keys })),
    );
    idp
}

fn ml_dsa_pair() -> PqdsaKeyPair {
    PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING).unwrap()
}

fn ml_dsa_jwk(pair: &PqdsaKeyPair, kid: &str) -> Value {
    json!({
        "kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": kid,
        "pub": b64(pair.public_key().as_ref()),
    })
}

fn ml_dsa_sign(pair: &PqdsaKeyPair, input: &[u8]) -> Vec<u8> {
    let mut signature = vec![0; signature::ML_DSA_65_SIGNING.signature_len()];
    let len = pair.sign(input, &mut signature).unwrap();
    assert_eq!(len, 3309);
    signature
}

fn ml_dsa_token(pair: &PqdsaKeyPair, kid: &str, claims: &Value) -> String {
    jws(&json!({"alg": "ML-DSA-65", "kid": kid}), claims, |input| {
        ml_dsa_sign(pair, input)
    })
}

#[tokio::test]
async fn an_ml_dsa_65_token_verifies_when_it_is_the_only_algorithm_announced() {
    let pair = ml_dsa_pair();
    let idp = ml_dsa_provider(vec![ml_dsa_jwk(&pair, "pq")]);
    let metadata = idp.provider().metadata(now()).await.unwrap();
    assert_eq!(metadata.signing_algorithms, [SigningAlgorithm::MlDsa65]);

    let claims = idp.id_claims(NONCE);
    let verified = verify(&idp, &ml_dsa_token(&pair, "pq", &claims))
        .await
        .unwrap();
    assert_eq!(verified.subject, SUBJECT);

    // `kid` and `use` are optional.
    let mut bare = ml_dsa_jwk(&pair, "pq");
    bare.as_object_mut().unwrap().remove("kid");
    bare.as_object_mut().unwrap().remove("use");
    let idp = ml_dsa_provider(vec![bare]);
    let token = jws(&json!({"alg": "ML-DSA-65"}), &claims, |input| {
        ml_dsa_sign(&pair, input)
    });
    verify(&idp, &token).await.unwrap();
}

#[tokio::test]
async fn an_ml_dsa_65_logout_token_verifies() {
    let pair = ml_dsa_pair();
    let idp = ml_dsa_provider(vec![ml_dsa_jwk(&pair, "pq")]);
    let token = ml_dsa_token(&pair, "pq", &idp.logout_claims());
    let logout = idp
        .provider()
        .verify_logout_token(&token, now())
        .await
        .unwrap();
    assert_eq!(logout.subject.as_deref(), Some(SUBJECT));

    let forged = ml_dsa_token(&ml_dsa_pair(), "pq", &idp.logout_claims());
    assert_eq!(
        idp.provider()
            .verify_logout_token(&forged, now())
            .await
            .unwrap_err(),
        Error::TokenSignatureInvalid
    );
}

#[tokio::test]
async fn an_altered_ml_dsa_65_token_is_refused() {
    let pair = ml_dsa_pair();
    let idp = ml_dsa_provider(vec![ml_dsa_jwk(&pair, "pq")]);
    let claims = idp.id_claims(NONCE);
    let header = json!({"alg": "ML-DSA-65", "kid": "pq"});
    let token = ml_dsa_token(&pair, "pq", &claims);
    verify(&idp, &token).await.unwrap();

    let mut other_claims = claims.clone();
    other_claims["sub"] = "subject-0002".into();
    let segments: Vec<&str> = token.split('.').collect();
    let altered_payload = format!(
        "{}.{}.{}",
        segments[0],
        b64(other_claims.to_string().as_bytes()),
        segments[2]
    );
    let altered_signature = jws(&header, &claims, |input| {
        let mut signature = ml_dsa_sign(&pair, input);
        signature[100] ^= 1;
        signature
    });
    let truncated = jws(&header, &claims, |input| {
        let mut signature = ml_dsa_sign(&pair, input);
        signature.pop();
        signature
    });
    let extended = jws(&header, &claims, |input| {
        let mut signature = ml_dsa_sign(&pair, input);
        signature.push(0);
        signature
    });
    let wrong_key = ml_dsa_token(&ml_dsa_pair(), "pq", &claims);
    for (case, token) in [
        ("payload", altered_payload),
        ("signature", altered_signature),
        ("truncated", truncated),
        ("extended", extended),
        ("wrong key", wrong_key),
    ] {
        assert_eq!(
            verify(&idp, &token).await.unwrap_err(),
            Error::TokenSignatureInvalid,
            "{case}"
        );
    }
}

#[tokio::test]
async fn an_akp_key_needs_its_algorithm_and_its_exact_length() {
    let pair = ml_dsa_pair();
    let public = pair.public_key().as_ref();
    let mut no_alg = ml_dsa_jwk(&pair, "pq");
    no_alg.as_object_mut().unwrap().remove("alg");
    let with = |name: &str, value: String| {
        let mut jwk = ml_dsa_jwk(&pair, "pq");
        jwk[name] = value.into();
        jwk
    };
    let unusable = [
        no_alg,
        with("alg", "ML-DSA-87".into()),
        with("alg", "ES256".into()),
        with("pub", b64(&public[..public.len() - 1])),
        with("pub", b64(&[public, &[0]].concat())),
        with("pub", String::new()),
    ];
    for jwk in unusable {
        // Alone, the key leaves the set without a usable key.
        let idp = ml_dsa_provider(vec![jwk.clone()]);
        let token = ml_dsa_token(&pair, "pq", &idp.id_claims(NONCE));
        assert_eq!(verify(&idp, &token).await.unwrap_err(), Error::JwksInvalid);

        // Beside a good key, it is skipped.
        let good = ml_dsa_pair();
        let idp = ml_dsa_provider(vec![jwk, ml_dsa_jwk(&good, "good")]);
        assert_eq!(verify(&idp, &token).await.unwrap_err(), Error::KeyUnknown);
        verify(&idp, &ml_dsa_token(&good, "good", &idp.id_claims(NONCE)))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn ml_dsa_65_and_the_other_algorithms_never_share_a_key() {
    let pair = ml_dsa_pair();
    let ec = EcKey::new("shared");
    let all = json!(["ES256", "RS256", "EdDSA", "ML-DSA-65"]);

    // An AKP key does not verify a token that names another algorithm.
    let idp = provider_announcing(all.clone(), vec![ml_dsa_jwk(&pair, "shared")]);
    let claims = idp.id_claims(NONCE);
    for alg in ["ES256", "RS256", "EdDSA"] {
        let token = jws(&json!({"alg": alg, "kid": "shared"}), &claims, |input| {
            ml_dsa_sign(&pair, input)
        });
        assert_eq!(
            verify(&idp, &token).await.unwrap_err(),
            Error::KeyUnknown,
            "{alg}"
        );
    }

    // Nor does an EC, RSA or Ed25519 key verify one that names ML-DSA-65,
    // whether or not the key names its own algorithm.
    let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let ed = Ed25519KeyPair::generate().unwrap();
    let mut ec_unbound = ec.jwk();
    ec_unbound.as_object_mut().unwrap().remove("alg");
    let ed_jwk = json!({
        "kty": "OKP", "crv": "Ed25519", "kid": "shared", "x": b64(ed.public_key().as_ref()),
    });
    let ec_signed = ec.sign_with_header(&json!({"alg": "ML-DSA-65", "kid": "shared"}), &claims);
    let pq_signed = ml_dsa_token(&pair, "shared", &claims);
    for jwk in [ec.jwk(), ec_unbound, rsa_jwk(&rsa, "shared", None), ed_jwk] {
        let idp = provider_announcing(all.clone(), vec![jwk]);
        for token in [&ec_signed, &pq_signed] {
            assert_eq!(verify(&idp, token).await.unwrap_err(), Error::KeyUnknown);
        }
    }

    // With both keys under one id, each token is checked with its own kind.
    let idp = provider_announcing(all, vec![ec.jwk(), ml_dsa_jwk(&pair, "shared")]);
    verify(&idp, &ec.sign(&claims)).await.unwrap();
    verify(&idp, &pq_signed).await.unwrap();
    assert_eq!(
        verify(&idp, &ec_signed).await.unwrap_err(),
        Error::TokenSignatureInvalid
    );
}

#[tokio::test]
async fn at_hash_is_not_compared_under_ml_dsa_65() {
    let pair = ml_dsa_pair();
    let idp = ml_dsa_provider(vec![ml_dsa_jwk(&pair, "pq")]);
    let mut claims = idp.id_claims(NONCE);
    claims["at_hash"] = at_hash("another-access-token").into();
    let nonce = Secret::new(NONCE);
    let access = Secret::new("access-token-0001");
    idp.provider()
        .verify_id_token(
            &ml_dsa_token(&pair, "pq", &claims),
            &IdTokenExpectations {
                nonce: &nonce,
                access_token: Some(&access),
                max_age: None,
                min_auth_time: None,
            },
            now(),
        )
        .await
        .unwrap();
}

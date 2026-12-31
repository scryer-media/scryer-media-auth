//! Sign-in at a provider that knows this client by its key: the client proves
//! itself with a signed assertion (`private_key_jwt`), the provider answers
//! with an ID token and a refresh token and need not issue an access token,
//! and the sign-in lasts as long as it can be renewed.

use std::sync::Arc;
use std::time::SystemTime;

use crate::client::{self, IdTokenResponse};
use crate::client_key::{ASSERTION_TYPE, ClientKey};
use crate::error::{Endpoint, Error, ProviderErrorCode, TokenClaim};
use crate::http::{HttpTransport, post_form};
use crate::linking::REVOCATION_LIMIT;
use crate::oidc::claims::{GroupsClaimName, VerifiedIdentity};
use crate::oidc::metadata::ProviderMetadata;
use crate::oidc::provider::{OidcProvider, PendingSignIn, SignInOptions, SignInStart};
use crate::oidc::token::{IdTokenClaims, IdTokenRules, NonceRule};
use crate::pkce::RandomSource;
use crate::secret::Secret;

/// The only scope asked for besides the extra ones.
const OPENID_SCOPE: &str = "openid";

/// The settings of one provider and the key this client is registered with.
#[derive(Debug, Clone)]
pub struct KeyClientSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_key: ClientKey,
    /// Asked for after `openid`.
    pub extra_scopes: Vec<String>,
}

/// A sign-in, new or renewed.
#[derive(Debug)]
pub struct KeySignIn {
    pub identity: VerifiedIdentity,
    /// The ID token's claims: when it expires, and any claim that `identity`
    /// does not carry, such as `amr`.
    pub claims: IdTokenClaims,
    /// The raw ID token.
    pub id_token: Secret,
    /// What the next renewal sends. Store it before anything else: the one
    /// before it may no longer work.
    pub refresh_token: Secret,
    /// `expires_in` as the provider sent it, in seconds.
    pub expires_in: Option<u64>,
}

/// The sign-in to renew.
#[derive(Debug, Clone, Copy)]
pub struct Renewal<'a> {
    /// The refresh token from the last answer that carried one.
    pub refresh_token: &'a Secret,
    /// The subject that signed in. A renewal for another one is refused.
    pub subject: &'a str,
    /// The first sign-in's `nonce`, if the caller kept it. A renewed ID token
    /// need not carry one; one that does must carry this one.
    pub nonce: Option<&'a Secret>,
}

/// How a renewal ended, when nothing was wrong with the answer.
#[derive(Debug)]
pub enum RenewalOutcome {
    /// The sign-in still stands.
    Renewed(Box<KeySignIn>),
    /// The provider answered that the sign-in is over (`invalid_grant`).
    Ended,
    /// The provider gave no answer: it could not be reached, said it is
    /// unavailable, or something in between answered for it. That says
    /// nothing about the sign-in. How long to go on without an answer is the
    /// caller's decision.
    Unavailable {
        cause: Error,
        /// Set when the provider had already replaced the refresh token and
        /// only its keys could not be read: the next renewal must send this
        /// one.
        refresh_token: Option<Secret>,
    },
}

/// One OpenID Connect provider that this client proves itself to with a key.
#[derive(Debug)]
pub struct OidcKeyClient {
    provider: OidcProvider,
    key: ClientKey,
    groups_claim: GroupsClaimName,
}

impl OidcKeyClient {
    pub fn new(settings: KeyClientSettings) -> Result<Self, Error> {
        let groups_claim = GroupsClaimName::default();
        Ok(Self {
            provider: OidcProvider::with_key(
                &settings.issuer,
                &settings.client_id,
                settings.extra_scopes,
                groups_claim.clone(),
            )?,
            key: settings.client_key,
            groups_claim,
        })
    }

    /// The provider's metadata, cached as `OidcProvider::metadata` does.
    pub async fn metadata(
        &self,
        http: &dyn HttpTransport,
        now: SystemTime,
    ) -> Result<Arc<ProviderMetadata>, Error> {
        self.provider.metadata(http, now).await
    }

    /// Fetches discovery and the key set afresh, for a settings check.
    pub async fn check(
        &self,
        http: &dyn HttpTransport,
        now: SystemTime,
    ) -> Result<Arc<ProviderMetadata>, Error> {
        self.provider.check(http, now).await
    }

    /// Starts a sign-in: the authorization code request with PKCE S256,
    /// `state` and `nonce`, for `openid` and the extra scopes.
    pub async fn start_sign_in(
        &self,
        http: &dyn HttpTransport,
        redirect_uri: &str,
        options: SignInOptions,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<SignInStart, Error> {
        let mut scopes = vec![OPENID_SCOPE.to_string()];
        scopes.extend(self.provider.extra_scopes().iter().cloned());
        self.provider
            .start_with_scopes(http, redirect_uri, options, |_| scopes, random, now)
            .await
    }

    /// Completes a sign-in from the callback's query parameters: checks the
    /// response, exchanges the code and verifies the ID token. UserInfo is
    /// never asked: there may be no access token to ask it with.
    pub async fn finish_sign_in(
        &self,
        http: &dyn HttpTransport,
        callback: &[(String, String)],
        pending: &PendingSignIn,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<KeySignIn, Error> {
        let client = self.provider.client(pending.redirect_uri.as_str())?;
        let metadata = self.provider.metadata(http, now).await?;
        let server = metadata.authorization_server();
        let code = client::read_callback(&server, callback, &pending.state)?;
        let assertion = self.assertion(&metadata, random, now)?;
        let tokens = client::exchange_code_with_key(
            http,
            &server,
            &client,
            &assertion,
            &code,
            &pending.code_verifier,
        )
        .await
        .map_err(client_refusal)?;
        let refresh_token = tokens
            .refresh_token
            .clone()
            .ok_or(Error::TokenResponseInvalid)?;
        let claims = self
            .provider
            .verify(
                http,
                tokens.id_token.expose(),
                &IdTokenRules {
                    nonce: NonceRule::Required(&pending.nonce),
                    access_token: None,
                    max_age: pending.max_age,
                    min_auth_time: pending.min_auth_time,
                },
                now,
            )
            .await?;
        Ok(self.sign_in(tokens, claims, refresh_token))
    }

    /// Asks the provider whether a sign-in still stands (OpenID Connect Core
    /// 1.0 section 12). Never run two renewals of one sign-in at once, and
    /// store the refresh token of the outcome before anything else.
    ///
    /// An `Err` is neither an end nor an outage: the provider refused this
    /// client (`Error::ClientRejected`), the ID token it sent failed a check,
    /// or this client's settings are wrong. Such an answer renews nothing.
    pub async fn renew(
        &self,
        http: &dyn HttpTransport,
        renewal: &Renewal<'_>,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<RenewalOutcome, Error> {
        // The keys are read first, so an outage is met before the provider
        // replaces the refresh token.
        let metadata = match self.provider.metadata_and_keys(http, now).await {
            Ok(metadata) => metadata,
            Err(error) => return not_renewed(error, None),
        };
        let assertion = self.assertion(&metadata, random, now)?;
        let tokens = match client::refresh_with_key(
            http,
            &metadata.authorization_server(),
            &assertion,
            renewal.refresh_token,
        )
        .await
        {
            Ok(tokens) => tokens,
            Err(error) => return not_renewed(error, None),
        };
        let rules = IdTokenRules {
            nonce: NonceRule::SameIfPresent(renewal.nonce),
            access_token: None,
            max_age: None,
            min_auth_time: None,
        };
        let claims = match self
            .provider
            .verify(http, tokens.id_token.expose(), &rules, now)
            .await
        {
            Ok(claims) => claims,
            Err(error) => return not_renewed(error, tokens.refresh_token),
        };
        if claims.subject != renewal.subject {
            return Err(Error::TokenClaimInvalid {
                claim: TokenClaim::Sub,
            });
        }
        // RFC 6749 section 6: without a new refresh token the one sent stays
        // in use.
        let refresh_token = tokens
            .refresh_token
            .clone()
            .unwrap_or_else(|| renewal.refresh_token.clone());
        Ok(RenewalOutcome::Renewed(Box::new(self.sign_in(
            tokens,
            claims,
            refresh_token,
        ))))
    }

    /// Ends one sign-in at the provider by revoking its refresh token
    /// (RFC 7009). A token the provider no longer knows is a success too.
    pub async fn end_sign_in(
        &self,
        http: &dyn HttpTransport,
        refresh_token: &Secret,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<(), Error> {
        let metadata = self.provider.metadata(http, now).await?;
        let endpoint = metadata
            .revocation_endpoint
            .as_ref()
            .ok_or(Error::EndpointNotOffered {
                endpoint: Endpoint::Revocation,
            })?;
        let assertion = self.assertion(&metadata, random, now)?;
        let response = post_form(
            http,
            endpoint,
            Endpoint::Revocation,
            REVOCATION_LIMIT,
            &[
                ("token", refresh_token.expose()),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.expose()),
            ],
            None,
        )
        .await?;
        // RFC 7009 section 2.2 asks for 200; some providers answer 204, as
        // there is no body.
        if matches!(response.status, 200 | 204) {
            return Ok(());
        }
        Err(client::revocation_refusal(&response))
    }

    fn assertion(
        &self,
        metadata: &ProviderMetadata,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<Secret, Error> {
        self.key
            .assertion(self.provider.client_id(), &metadata.issuer, random, now)
    }

    fn sign_in(
        &self,
        tokens: IdTokenResponse,
        claims: IdTokenClaims,
        refresh_token: Secret,
    ) -> KeySignIn {
        KeySignIn {
            identity: VerifiedIdentity::from_id_token(claims.clone(), &self.groups_claim),
            claims,
            id_token: tokens.id_token,
            refresh_token,
            expires_in: tokens.expires_in,
        }
    }
}

/// Gives the refusal of this client itself its own variant.
fn client_refusal(error: Error) -> Error {
    match error {
        Error::TokenRequestRefused {
            code: ProviderErrorCode::InvalidClient,
            ..
        } => Error::ClientRejected {
            endpoint: Endpoint::Token,
        },
        other => other,
    }
}

/// The outcome of a renewal that failed with `error`. `refresh_token` is the
/// new one, when the provider had already sent it.
fn not_renewed(error: Error, refresh_token: Option<Secret>) -> Result<RenewalOutcome, Error> {
    let unavailable = match &error {
        Error::TokenRequestRefused {
            code: ProviderErrorCode::InvalidGrant,
            ..
        } => return Ok(RenewalOutcome::Ended),
        Error::TokenRequestRefused {
            code: ProviderErrorCode::TemporarilyUnavailable | ProviderErrorCode::ServerError,
            ..
        }
        | Error::ProviderUnreachable { .. }
        | Error::ProviderTimeout { .. }
        | Error::ProviderTls { .. }
        | Error::ProviderAddressRefused { .. }
        | Error::ProviderUnavailable { .. }
        | Error::ProviderHttpStatus { .. }
        | Error::ResponseTooLarge { .. }
        | Error::ResponseMalformed { .. } => true,
        _ => false,
    };
    if unavailable {
        return Ok(RenewalOutcome::Unavailable {
            cause: error,
            refresh_token,
        });
    }
    Err(client_refusal(error))
}

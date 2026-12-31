//! The private key a client proves itself with instead of a secret
//! (`private_key_jwt`, OpenID Connect Core 1.0 section 9 and RFC 7523).

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::error::Error;
use crate::pkce::{self, RandomSource};
use crate::secret::Secret;

/// How long a client assertion is valid, in seconds. A new one is made for
/// every request.
pub const ASSERTION_LIFETIME_SECS: i64 = 120;
/// `client_assertion_type` of a signed JWT (RFC 7523 section 2.2).
pub(crate) const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Random bytes behind an assertion's `jti`.
const JTI_RANDOM_BYTES: usize = 32;
/// The largest key file read.
const MAX_PEM_LEN: usize = 16 * 1024;
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

const DER_INTEGER: u8 = 0x02;
const DER_OBJECT_IDENTIFIER: u8 = 0x06;
const DER_SEQUENCE: u8 = 0x30;
/// `id-Ed25519`, 1.3.101.112 (RFC 8410 section 3).
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

/// An Ed25519 private key registered at the provider for this client. It never
/// leaves this type: only signatures do, and `Debug` prints a placeholder.
#[derive(Clone)]
pub struct ClientKey(Arc<Ed25519KeyPair>);

impl ClientKey {
    /// Reads the content of a PEM file that holds one unencrypted PKCS#8
    /// Ed25519 private key.
    ///
    /// `Error::ClientKeyUnsupported` means the file holds a private key of
    /// another kind, `Error::ClientKeyInvalid` that it holds no readable one.
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<Self, Error> {
        let der = pem_content(pem).ok_or(Error::ClientKeyInvalid)?;
        let algorithm = key_algorithm(&der).ok_or(Error::ClientKeyInvalid)?;
        if algorithm != ED25519_OID {
            return Err(Error::ClientKeyUnsupported);
        }
        Ed25519KeyPair::from_pkcs8(&der)
            .map(|pair| Self(Arc::new(pair)))
            .map_err(|_| Error::ClientKeyInvalid)
    }

    /// The raw 32-byte public key, to register at the provider.
    pub fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// Signs an assertion that this client is `client_id`, for the provider
    /// named `audience` only. The `jti` is new each time.
    pub(crate) fn assertion(
        &self,
        client_id: &str,
        audience: &str,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<Secret, Error> {
        let now = crate::unix(now);
        let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT"});
        let claims = serde_json::json!({
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "iat": now,
            "exp": now.saturating_add(ASSERTION_LIFETIME_SECS),
            "jti": pkce::random_urlsafe(random, JTI_RANDOM_BYTES)?,
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .0
            .try_sign(input.as_bytes())
            .map_err(|_| Error::ClientKeyInvalid)?;
        Ok(Secret::new(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(signature.as_ref())
        )))
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey(<redacted>)")
    }
}

/// The bytes of the one `PRIVATE KEY` block that `pem` consists of.
fn pem_content(pem: &[u8]) -> Option<Vec<u8>> {
    if pem.len() > MAX_PEM_LEN {
        return None;
    }
    let body = std::str::from_utf8(pem)
        .ok()?
        .trim()
        .strip_prefix(PEM_BEGIN)?
        .strip_suffix(PEM_END)?;
    let encoded: String = body.split_ascii_whitespace().collect();
    STANDARD.decode(encoded).ok()
}

/// The algorithm identifier of a PKCS#8 private key (RFC 5958 section 2), so
/// a key of another kind is told apart from a damaged file.
fn key_algorithm(der: &[u8]) -> Option<&[u8]> {
    let (key, _) = der_element(der, DER_SEQUENCE)?;
    let (_, after_version) = der_element(key, DER_INTEGER)?;
    let (algorithm, _) = der_element(after_version, DER_SEQUENCE)?;
    let (identifier, _) = der_element(algorithm, DER_OBJECT_IDENTIFIER)?;
    Some(identifier)
}

/// The content of the element with `tag` that `input` starts with, and what
/// follows it.
fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    if first < 0x80 {
        return rest.split_at_checked(usize::from(first));
    }
    // The long form: the low bits count the length's own bytes. Two hold
    // every length `MAX_PEM_LEN` allows.
    let (length, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
    let length = match *length {
        [low] => usize::from(low),
        [high, low] => usize::from(u16::from_be_bytes([high, low])),
        _ => return None,
    };
    rest.split_at_checked(length)
}

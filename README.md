# scryer-media-auth
Sign-in library: OpenID Connect, OAuth 2, passkeys and one-time codes.

- OpenID Connect: `scryer_media_auth::oidc`
- OAuth 2: `scryer_media_auth::client`, `client_key`, `linking` and `pkce`
- Passkeys: `scryer_media_auth::passkey`, with the `passkey` feature
- One-time codes: `scryer_media_auth::otp`, with the `otp` feature

The crate opens no connection, reads no clock and stores nothing. The caller supplies:

- `HttpTransport`: sends one bounded request and returns the answer. It checks certificates, follows no redirect and sets its own time limit.
- The time, as `now`, wherever a token or a cache is checked.
- `RandomSource`: `OsRandom` uses the operating system's generator, and nothing is started when it fails.

Every refusal is an `Error` with a stable `Reason` code. Secrets, tokens and codes never appear in errors or `Debug` output.

## Linking to another app

`scryer_media_auth::linking` is for a public client: it reads the server's metadata (RFC 8414), registers itself (RFC 7591), exchanges the code with PKCE S256, refreshes and revokes (RFC 7009). The issuer may use `http` or `https`, and every endpoint must be on the issuer's scheme, host and port. The metadata is read from the RFC 8414 address; when that answers 404 and the issuer has a path, from `{issuer}/.well-known/oauth-authorization-server`.

```rust,ignore
let server = linking::fetch_server_metadata(&http, "https://app.example.com").await?;
let request = RegistrationRequest { client_name: "My app", redirect_uris: &[callback], client_uri: None, software_id: None };
let registered = linking::register_client(&http, &server, &request).await?;

let client = ClientConfig::public(&registered.client_id, callback)?;
let start = client::authorization_url(&server.authorization_server(), &client, &scopes, &[], &OsRandom)?;
// Keep `start.state` and `start.code_verifier`, send the browser to `start.url`, then on the callback:
let code = client::read_callback(&server.authorization_server(), &params, &state)?;
let tokens = linking::exchange_code(&http, &server, &client, &code, &code_verifier).await?;
```

`Error::GrantInvalid` means the link is gone. `Error::ClientRejected` means the app must register again.

## Sign-in with OpenID Connect

`scryer_media_auth::oidc` signs a person in at one provider. It reads discovery and the key set, checks the ID token, asks UserInfo when the ID token lacks something the caller needs, reads a groups claim, checks back-channel logout tokens and builds the logout address.

```rust,ignore
let provider = OidcProvider::new(settings)?;
let start = provider.start_sign_in(&http, callback, SignInOptions::default(), &OsRandom, now).await?;
// Keep `start.pending`, send the browser to `start.url`, then on the callback:
let sign_in = provider.finish_sign_in(&http, &params, &pending, needs, now).await?;
```

### With a key instead of a secret

`oidc::OidcKeyClient` is for a provider that knows the client by an Ed25519 key. The client proves itself with a signed assertion (`private_key_jwt`, RFC 7523). The provider answers with an ID token and a refresh token; it need not issue an access token, and UserInfo is never asked.

```rust,ignore
let client_key = ClientKey::from_pkcs8_pem(&key_file)?;
let client = OidcKeyClient::new(KeyClientSettings { issuer, client_id, client_key, extra_scopes: vec![] })?;
let start = client.start_sign_in(&http, callback, SignInOptions::default(), &OsRandom, now).await?;
let sign_in = client.finish_sign_in(&http, &params, &pending, &OsRandom, now).await?;

// Before the ID token expires. Store the new refresh token first.
let renewal = Renewal { refresh_token: &stored, subject: &subject, nonce: None };
match client.renew(&http, &renewal, &OsRandom, now).await? {
    RenewalOutcome::Renewed(sign_in) => {}
    RenewalOutcome::Ended => {}
    RenewalOutcome::Unavailable { cause, refresh_token } => {}
}
client.end_sign_in(&http, &sign_in.refresh_token, &OsRandom, now).await?;
```

`Ended` is the provider's own answer that the sign-in is over. `Unavailable` is no answer: the caller decides how long to go on, and stores `refresh_token` when it is set. An `Err` means the client was refused, a setting is wrong or the ID token failed a check.

The identity is `issuer` plus `subject`. Who may sign in, and what a session is, is the caller's decision.

## Licence

GPL-3.0-only. See `LICENSE`.

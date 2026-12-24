// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! The simulated OpenID Connect identity provider (IDN-1,
//! `../../design/sentin8-simul8-simulators-design.md` §2.5).
//!
//! `sentin8:auth`'s enterprise-connection flow is an OIDC client: it reads the
//! discovery document, redirects the user to `authorization_endpoint`, exchanges
//! the code at `token_endpoint`, fetches `jwks_uri` and verifies the id_token
//! signature, then extracts the email claim. This module serves that exact flow
//! so an environment's enterprise connection can point at the simulator
//! unchanged.
//!
//! The id_token is a real ES256 JWT signed by a key the simulator generated and
//! publishes in its JWKS, so the platform's own verifier accepts it.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use base64::Engine;
use serde_json::{json, Value};

use crate::handlers::AppState;

/// The issuer URL the discovery document advertises (set from the request or
/// `SIMUL8_IDENTITY_ISSUER`).
fn issuer(state: &AppState) -> String {
    state.issuer.clone()
}

/// The ES256 signing state: a P-256 key pair and the kid.
pub struct OidcState {
    /// The P-256 signing key.
    pub key: p256::ecdsa::SigningKey,
    /// The key id the JWKS and the JWT header carry.
    pub kid: String,
    /// Authorization codes issued, keyed by code.
    pub codes: HashMap<String, CodeGrant>,
    /// The next sequence number for codes and tokens.
    pub seq: u64,
}

/// What an authorization code carries.
#[derive(Debug, Clone)]
pub struct CodeGrant {
    /// The client the code was issued to.
    pub client_id: String,
    /// The subject (the user's stable id).
    pub subject: String,
    /// The email claim.
    pub email: String,
    /// The nonce echoed into the id_token.
    pub nonce: Option<String>,
    /// The PKCE challenge the code is bound to.
    pub code_challenge: Option<String>,
    /// The scopes granted.
    pub scope: String,
}

impl Default for OidcState {
    fn default() -> Self {
        Self::new()
    }
}

impl OidcState {
    /// Build the state with a fresh P-256 key.
    #[must_use]
    pub fn new() -> Self {
        // A fixed key keeps the simulator deterministic across restarts.
        let seed = [0x5au8; 32];
        let key = p256::ecdsa::SigningKey::from_bytes(&seed.into())
            .expect("simul8-identity: P-256 key");
        Self {
            key,
            kid: "simul8-idp-1".to_string(),
            codes: HashMap::new(),
            seq: 0,
        }
    }

    /// The public JWK for the signing key.
    #[must_use]
    pub fn public_jwk(&self) -> Value {
        let vk = self.key.verifying_key();
        let point = vk.to_encoded_point(false);
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(&point.x().expect("x")[..]);
        let y = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(&point.y().expect("y")[..]);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "kid": self.kid,
            "use": "sig",
            "alg": "ES256",
            "x": x,
            "y": y,
        })
    }

    /// Sign an ES256 JWT over the claims.
    #[must_use]
    pub fn sign_jwt(&self, claims: &Value) -> String {
        use p256::ecdsa::signature::Signer;
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap_or_default());
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).unwrap_or_default());
        let signing_input = format!("{h}.{p}");
        let sig: p256::ecdsa::Signature = self.key.sign(signing_input.as_bytes());
        let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{s}")
    }
}

/// `GET /.well-known/openid-configuration` - the OIDC discovery document.
#[utoipa::path(get, path = "/.well-known/openid-configuration", tag = "oidc",
    responses((status = 200, description = "The OIDC discovery document")))]
pub async fn discovery(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "oidc-idp").await
    {
        return Err((status, msg));
    }
    let iss = issuer(&state);
    Ok(Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "jwks_uri": format!("{iss}/jwks"),
        "userinfo_endpoint": format!("{iss}/userinfo"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "email", "profile", "groups"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
    })))
}

/// `GET /jwks` - the JWKS document the platform verifies id_tokens against.
#[utoipa::path(get, path = "/jwks", tag = "oidc",
    responses((status = 200, description = "The JWKS document")))]
pub async fn jwks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "oidc-idp").await
    {
        return Err((status, msg));
    }
    let jwk = state.oidc_lock().public_jwk();
    Ok(Json(json!({ "keys": [jwk] })))
}


/// The scripted outcome for the OIDC simulator, when an active scenario
/// declares one.
///
/// A scenario script may carry `outcomes: [{ "match": "<email>", "outcome":
/// "invalid_request|access_denied|server_error" }]` or a plain `failure`
/// string. When no scenario is active or nothing matches, the provider answers
/// the success path.
async fn scripted_outcome(state: &AppState, match_value: &str) -> Option<String> {
    let env_id = state.env_id?;
    let scenario = simul8::runtime::active_scenario(&state.runtime, env_id, "oidc-idp").await?;
    if let Some(failure) = scenario.script.get("failure").and_then(|v| v.as_str()) {
        return Some(failure.to_string());
    }
    let outcomes = scenario.script.get("outcomes")?.as_array()?;
    for entry in outcomes {
        let matches = entry
            .get("match")
            .and_then(|v| v.as_str())
            .map(|m| m == match_value)
            .unwrap_or(false);
        if matches {
            return entry.get("outcome").and_then(|v| v.as_str()).map(str::to_string);
        }
    }
    None
}

/// The group and role claims a scenario can script (defaults to one group).
fn scripted_groups(state: &AppState) -> Vec<String> {
    let _ = state;
    vec!["simul8-simulated".to_string()]
}

/// `GET /authorize` - the authorization endpoint.
///
/// Issues a code immediately (the simulated user consents) and redirects back
/// to the client's `redirect_uri` with `code` and `state`.
pub async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>
) -> Result<Response, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "oidc-idp")
            .await
    {
        return Err((status, msg));
    }

    let client_id = q.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = q
        .get("redirect_uri")
        .cloned()
        .ok_or((StatusCode::BAD_REQUEST, "redirect_uri is required".to_string()))?;
    let scope = q.get("scope").cloned().unwrap_or_else(|| "openid email".to_string());
    let nonce = q.get("nonce").cloned();
    let code_challenge = q.get("code_challenge").cloned();
    let state_param = q.get("state").cloned().unwrap_or_default();
    let email = q
        .get("login_hint")
        .cloned()
        .unwrap_or_else(|| "simulated.user@example.test".to_string());

    // Configurable failure scene (IDN-1): an active scenario can make the
    // provider refuse the authorization for a matched subject.
    if let Some(outcome) = scripted_outcome(&state, &email).await {
        let location = format!(
            "{redirect_uri}?error={outcome}&state={state_param}"
        );
        return Ok(Redirect::to(&location).into_response());
    }

    let code = {
        let mut oidc = state.oidc_lock();
        oidc.seq += 1;
        let code = format!("simul8-code-{}", oidc.seq);
        oidc.codes.insert(
            code.clone(),
            CodeGrant {
                client_id,
                subject: format!("simul8-subject:{email}"),
                email,
                nonce,
                code_challenge,
                scope,
            },
        );
        code
    };

    let location = format!("{redirect_uri}?code={code}&state={state_param}");
    Ok(Redirect::to(&location).into_response())
}

/// `POST /token` - the token endpoint (the authorization_code grant).
///
/// # Errors
/// Returns 400 when the code is unknown or the PKCE verifier does not match.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: axum::Form<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "oidc-idp")
            .await
    {
        return Err((status, msg));
    }

    let code = form
        .get("code")
        .cloned()
        .ok_or((StatusCode::BAD_REQUEST, "code is required".to_string()))?;
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();

    let grant = {
        let mut oidc = state.oidc_lock();
        oidc.codes.remove(&code)
    }
    .ok_or((StatusCode::BAD_REQUEST, "unknown authorization code".to_string()))?;

    if let Some(challenge) = grant.code_challenge.as_deref() {
        let computed = pkce_s256(&verifier);
        if computed != challenge {
            return Err((StatusCode::BAD_REQUEST, "PKCE verification failed".to_string()));
        }
    }

    let iss = issuer(&state);
    let now = chrono::Utc::now().timestamp();
    let claims = {
        let mut oidc = state.oidc_lock();
        oidc.seq += 1;
        let seq = oidc.seq;
        json!({
            "iss": iss,
            "sub": grant.subject,
            "aud": grant.client_id,
            "exp": now + 300,
            "iat": now,
            "nonce": grant.nonce,
            "email": grant.email,
            "email_verified": true,
            "name": "Simulated User",
            "scope": grant.scope,
            "groups": scripted_groups(&state),
            "roles": ["simulated-user"],
            "amr": ["pwd"],
            "acr": "urn:simul8:simulated:loa1",
            "simul8_seq": seq,
        })
    };
    let id_token = {
        let oidc = state.oidc_lock();
        oidc.sign_jwt(&claims)
    };
    Ok(Json(json!({
        "access_token": format!("simul8-access-{}", grant.subject),
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
        "scope": grant.scope,
    })))
}

/// `GET /userinfo` - the userinfo endpoint.
pub async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "oidc-idp")
            .await
    {
        return Err((status, msg));
    }

    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
    let subject = bearer.strip_prefix("simul8-access-").unwrap_or(bearer);
    Ok(Json(json!({
        "sub": subject,
        "email": subject.strip_prefix("simul8-subject:").unwrap_or(subject),
        "email_verified": true,
        "name": "Simulated User",
        "groups": scripted_groups(&state),
    })))
}

/// Compute the PKCE S256 challenge for a verifier.
#[must_use]
pub fn pkce_s256(verifier: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jwk_is_one_es256_public_key() {
        let state = OidcState::new();
        let jwk = state.public_jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], "simul8-idp-1");
        assert!(jwk["x"].as_str().is_some_and(|x| !x.is_empty()));
    }

    #[test]
    fn a_signed_jwt_carries_a_three_part_es256_header() {
        let state = OidcState::new();
        let token = state.sign_jwt(&json!({ "sub": "u1", "aud": "client" }));
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[0])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "simul8-idp-1");
    }

    #[test]
    fn pkce_s256_is_the_rfc_test_vector() {
        // RFC 7636 Appendix B.
        assert_eq!(
            pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}

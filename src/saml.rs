// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! The simulated SAML identity provider (IDN-2,
//! `../../design/sentin8-simul8-simulators-design.md` §2.5).
//!
//! `sentin8:auth`'s SAML connection flow redirects to the IdP SSO URL it reads
//! from the connection's `metadata_url` (with `RelayState`), the user
//! authenticates, and the IdP posts a `SAMLResponse` form field back to the
//! ACS. This module serves the metadata document and the IdP SSO endpoint that
//! produces the response, and the ACS-side response shape the platform parses
//! (`NameID` email, `InResponseTo`, `NotOnOrAfter`).

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::Engine;
use serde_json::{json, Value};

use crate::handlers::AppState;

/// The IdP entity id, derived from the issuer.
fn entity_id(state: &AppState) -> String {
    format!("{}/saml/metadata", state.issuer)
}

/// `GET /saml/metadata` - the IdP metadata document (entity descriptor with
/// the SSO endpoint).
#[utoipa::path(get, path = "/saml/metadata", tag = "saml",
    responses((status = 200, description = "The IdP SAML metadata XML")))]
pub async fn metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "saml-idp").await
    {
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    let entity = entity_id(&state);
    let sso = format!("{}/saml/sso", state.issuer);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor entityID="{entity}" xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso}"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        xml,
    )
        .into_response()
}

/// Build a SAML Response document carrying the email NameID.
#[must_use]
pub fn build_response_xml(issuer: &str, email: &str, in_response_to: &str) -> String {
    let now = chrono::Utc::now();
    let issue_instant = now.to_rfc3339();
    let not_on_or_after = (now + chrono::Duration::minutes(5)).to_rfc3339();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="{in_response_to}" IssueInstant="{issue_instant}" Destination="">
  <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="simul8-assertion-1" IssueInstant="{issue_instant}">
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>
    </saml:Subject>
    <saml:Conditions NotOnOrAfter="{not_on_or_after}"/>
    <saml:AttributeStatement>
      <saml:Attribute Name="email">
        <saml:AttributeValue>{email}</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#
    )
}

/// `GET /saml/sso` - the IdP SSO endpoint.
///
/// The simulated user is authenticated: the endpoint renders an auto-posting
/// form carrying the base64 `SAMLResponse` and the caller's `RelayState`.
pub async fn sso(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Html<String> {
    if let Err((_status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "saml-idp").await
    {
        return Html(format!("<html><body>{} - the simulator is disabled</body></html>", msg));
    }
    let relay_state = q.get("RelayState").cloned().unwrap_or_default();
    let email = q
        .get("login_hint")
        .cloned()
        .unwrap_or_else(|| "simulated.user@example.test".to_string());
    let acs = q.get("acs_url").cloned().unwrap_or_else(|| {
        format!("{}/saml/acs", state.issuer)
    });
    let xml = build_response_xml(&state.issuer, &email, &relay_state);
    let encoded = base64::engine::general_purpose::STANDARD.encode(xml.as_bytes());
    Html(format!(
        r#"<!DOCTYPE html><html><body><form id="saml" method="post" action="{acs}">
<input type="hidden" name="SAMLResponse" value="{encoded}"/>
<input type="hidden" name="RelayState" value="{relay_state}"/>
</form><script>document.getElementById("saml").submit();</script></body></html>"#
    ))
}

/// `POST /saml/acs` - the simulated ACS endpoint.
///
/// The platform's SAML ACS parses the response shape; this endpoint echoes the
/// decoded claims so an operator can inspect a scripted assertion.
///
/// # Errors
/// Returns 400 when `SAMLResponse` is missing or not base64.
pub async fn acs(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: axum::Form<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "saml-idp")
            .await
    {
        return Err((status, msg));
    }

    let raw = form
        .get("SAMLResponse")
        .cloned()
        .ok_or((StatusCode::BAD_REQUEST, "missing SAMLResponse".to_string()))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64 SAMLResponse: {e}")))?;
    let xml = String::from_utf8_lossy(&decoded);
    let email = extract_nameid(&xml);
    let run_id = crate::handlers::record_simulated(
        &state,
        "saml-idp",
        json!({ "relay_state": form.get("RelayState") }),
        json!({ "email": email }),
        "asserted",
    )
    .await;
    Ok(Json(json!({
        "simulator": "saml-idp",
        "email": email,
        "relay_state": form.get("RelayState"),
        "simulated": true,
        "run_id": run_id,
    })))
}

/// Extract the `NameID` text from a SAML Response XML.
#[must_use]
pub fn extract_nameid(xml: &str) -> Option<String> {
    let start = xml.find("<saml:NameID")?;
    let open_end = xml[start..].find('>')? + start + 1;
    let close = xml[open_end..].find("</saml:NameID>")? + open_end;
    Some(xml[open_end..close].trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_response_xml_carries_the_email_as_nameid() {
        let xml = build_response_xml("https://idp.test", "a@b.test", "relay-1");
        assert_eq!(extract_nameid(&xml).as_deref(), Some("a@b.test"));
        assert!(xml.contains("InResponseTo=\"relay-1\""));
        assert!(xml.contains("NotOnOrAfter="));
    }

    #[test]
    fn nameid_is_none_when_missing() {
        assert_eq!(extract_nameid("<xml/>"), None);
    }
}

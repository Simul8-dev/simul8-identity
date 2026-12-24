// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI spec assembly for Simul8:Identity.

use utoipa::OpenApi;

/// The OpenAPI document for this service.
#[derive(OpenApi)]
#[openapi(
    info(title = "Simul8:Identity", version = "1.0.0"),
    paths(crate::handlers::health, crate::oidc::discovery, crate::oidc::jwks,
        crate::saml::metadata)
)]
pub struct IdentityOpenApi;

/// Dump the OpenAPI document as JSON (for the registration printer).
#[must_use]
pub fn dump() -> serde_json::Value {
    serde_json::to_value(IdentityOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}

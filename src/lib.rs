// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! # Simul8:Identity - the enterprise identity provider outside world
//!
//! Owns the outside-world identity protocols an environment needs to federate
//! logins without a live IdP (design of record §2.5):
//!
//! - **IDN-1**: an OpenID Connect provider - discovery, authorization, token,
//!   JWKS and userinfo - whose `id_token` is a real ES256 JWT signed by a key
//!   the simulator publishes in its JWKS, so the platform's own verifier
//!   accepts it.
//! - **IDN-2**: a SAML identity provider - metadata, the IdP SSO endpoint and
//!   the response shape the platform's ACS parses (`NameID` email,
//!   `InResponseTo`, `NotOnOrAfter`).
//!
//! Design reference: `simul8/DESIGN.md` and
//! `../../design/sentin8-simul8-simulators-design.md` §2.5.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// HTTP handlers: state, run recorder and health.
pub mod handlers;
/// The OpenID Connect identity provider (IDN-1).
pub mod oidc;
/// OpenAPI spec assembly.
pub mod openapi;
/// Service self-registration declarations.
pub mod registration;
/// The SAML identity provider (IDN-2).
pub mod saml;
/// Axum state construction and the router.
pub mod server;

// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! Axum state and router for Simul8:Identity (`simul8/DESIGN.md` §2.1).

use std::collections::HashMap;
use std::sync::Arc;

use axum::routing::{get, post};
use uuid::Uuid;

use crate::handlers::AppState;
use crate::oidc::OidcState;

/// The simulator ids this family owns.
pub const SIMULATORS: &[&str] = &["oidc-idp", "saml-idp"];

/// The schema this family owns.
pub const SCHEMA: &str = "identity";

/// Build the service state.
///
/// # Errors
///
/// Returns the error from any boot step the shell surfaces.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("simul8:identity").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(error = %e, "simul8-identity: workload registry unavailable at boot");
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("simul8:identity")
            }
        };

    let runtime = simul8::runtime::SimulatorState {
        config: Arc::new(simul8::runtime::SimulatorConfig::new(
            "simul8:identity",
            simul8::contracts::SimulatorFamily::Identity,
            SIMULATORS,
            SCHEMA,
        )
            .declaring(simul8::contracts::ProviderConfigDeclaration {
                provider_kind: "oidc".to_string(),
                config_keys: vec!["discovery_url".to_string(), "client_id".to_string()],
                target: "auth.enterprise_connections.discovery_url".to_string(),
                description: "An auth enterprise connection whose discovery_url is the simulator OIDC issuer".to_string(),
            })
            .declaring(simul8::contracts::ProviderConfigDeclaration {
                provider_kind: "saml".to_string(),
                config_keys: vec!["metadata_url".to_string(), "entity_id".to_string()],
                target: "auth.enterprise_connections.metadata_url".to_string(),
                description: "An auth SAML connection whose metadata_url is the simulator metadata".to_string(),
            })),
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
        scenarios: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        opt_ins: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
    };

    let env_id = std::env::var("SIMUL8_IDENTITY_ENV_ID")
        .ok()
        .and_then(|v| Uuid::parse_str(v.trim()).ok());
    let issuer = std::env::var("SIMUL8_IDENTITY_ISSUER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://localhost:8090".to_string()).trim_end_matches('/').to_string();

    simul8::runtime::boot_load_opt_in(&runtime, env_id).await;

    Ok(AppState {
        runtime,
        env_id,
        issuer,
        oidc: Arc::new(std::sync::Mutex::new(OidcState::new())),
    })
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(crate::handlers::health))
        // OIDC discovery, JWKS, authorize, token, userinfo (IDN-1).
        .route("/.well-known/openid-configuration", get(crate::oidc::discovery))
        .route("/jwks", get(crate::oidc::jwks))
        .route("/authorize", get(crate::oidc::authorize))
        .route("/token", post(crate::oidc::token))
        .route("/userinfo", get(crate::oidc::userinfo))
        // SAML metadata, IdP SSO, ACS (IDN-2).
        .route("/saml/metadata", get(crate::saml::metadata))
        .route("/saml/sso", get(crate::saml::sso))
        .route("/saml/acs", post(crate::saml::acs))
        .merge(simul8::runtime::management_routes(axum::Router::new()))
        .route(
            "/v1/admin/policy-sets",
            get(sentin8::shield::admin::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(sentin8::shield::admin::get_policy_set::<AppState>)
                .put(sentin8::shield::admin::put_policy_set::<AppState>)
                .delete(sentin8::shield::admin::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(sentin8::shield::admin::test_policy_set::<AppState>),
        )
}

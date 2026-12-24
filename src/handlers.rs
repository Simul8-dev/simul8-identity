// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Identity
// SPDX-License-Identifier: Apache-2.0

//! Simul8:Identity handlers - the shared state, the run recorder and the
//! health probe. The protocol endpoints live in `oidc` and `saml`.

use std::sync::Arc;

use axum::Json;
use serde_json::Value;
use uuid::Uuid;

use crate::oidc::OidcState;

/// The shared service state.
#[derive(Clone)]
pub struct AppState {
    /// The shared simulator runtime state.
    pub runtime: simul8::runtime::SimulatorState,
    /// The environment the protocol endpoints answer for.
    pub env_id: Option<Uuid>,
    /// The issuer URL the discovery document advertises.
    pub issuer: String,
    /// The OIDC signing and grant state (behind a mutex for the grant map).
    pub oidc: Arc<std::sync::Mutex<OidcState>>,
}

impl AppState {
    /// Lock the OIDC state for a mutation or a read.
    #[must_use]
    pub fn oidc_lock(&self) -> std::sync::MutexGuard<'_, OidcState> {
        self.oidc.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.runtime.admin
    }
}

impl simul8::runtime::HasSimulatorState for AppState {
    fn simulator_state(&self) -> &simul8::runtime::SimulatorState {
        &self.runtime
    }
}

/// Record one simulated interaction in this family's run log and audit
/// journal. Returns the run id (nil when there is no environment to attribute
/// it to).
pub async fn record_simulated(
    state: &AppState,
    simulator: &str,
    request: Value,
    response: Value,
    outcome: &str,
) -> Uuid {
    let Some(env_id) = state.env_id else {
        return Uuid::nil();
    };
    match simul8::runtime::record_run(
        &state.runtime,
        env_id,
        simulator,
        None,
        &request,
        &response,
        outcome,
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = ?e, simulator, "simul8-identity: run record failed");
            Uuid::nil()
        }
    }
}

/// `GET /v1/health` - liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "simul8:identity",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

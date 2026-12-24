# Simul8:Identity - Detailed Design Document

## 1. Scope & Context

Simul8:Identity owns the outside-world identity protocols an environment needs
to federate logins (design of record
`../../design/sentin8-simul8-simulators-design.md` §2.5). It owns the OIDC and
SAML endpoints, the in-memory grant/signing state, and the simulator records,
scenario store, run log and audit journal in schema `identity`.

It explicitly does NOT own:

| Concern | Owner |
|---|---|
| Enterprise connection storage and the SSO session | sentin8:auth |
| User creation and platform session issuance | sentin8:auth |
| The environment's connection configuration | the environment (Sentin8:Sys config) |

### System Context

```mermaid
graph TD
    ENV["environment config (enterprise connection)"] -->|"issuer_url / discovery_url"| C["Simul8:Identity"]
    AUTH["sentin8:auth"] -->|"OIDC / SAML"| C
    C --> DB[("PostgreSQL schema `identity`")]
```

## 2. Runtime Architecture

```mermaid
graph TD
    subgraph "simul8-identity"
        R["server::routes"] --> O["oidc"]
        R --> S["saml"]
        O --> OS["OidcState (key, grants)"]
        O --> H["handlers::record_simulated"]
        S --> H
        H --> RT["simul8::runtime"]
    end
    RT --> DB[("identity.* tables")]
```

### Request lifecycle - OIDC authorization code

```mermaid
sequenceDiagram
    participant Auth as sentin8:auth
    participant IdP as Simul8:Identity
    Auth->>IdP: GET /.well-known/openid-configuration
    IdP-->>Auth: authorization_endpoint, token_endpoint, jwks_uri
    Auth->>IdP: GET /authorize?client_id&redirect_uri&nonce&code_challenge
    IdP-->>Auth: 302 redirect_uri?code=...&state=...
    Auth->>IdP: POST /token (authorization_code + code_verifier)
    IdP-->>Auth: { id_token (ES256), access_token }
    Auth->>IdP: GET /jwks
    IdP-->>Auth: { keys: [EC P-256] }
```

## 3. Data Model

```mermaid
erDiagram
    SIMULATORS {
        uuid id PK
        uuid env_id
        text simulator
    }
    SCENARIOS {
        uuid id PK
        uuid env_id
        text simulator
        jsonb script
    }
    RUNS {
        uuid id PK
        uuid env_id
        text simulator
        jsonb request
        jsonb response
    }
    SIMULATORS ||--o{ RUNS : "records"
```

## 4. API Surface

| Endpoint | Purpose | Auth |
|---|---|---|
| `GET /.well-known/openid-configuration` | OIDC discovery | public |
| `GET /jwks` | The signing JWKS | public |
| `GET /authorize` | OIDC authorization | public (browser redirect) |
| `POST /token` | OIDC code exchange | public (client auth) |
| `GET /userinfo` | OIDC userinfo | bearer token |
| `GET /saml/metadata` | SAML IdP metadata | public |
| `GET /saml/sso` | SAML IdP SSO | public (browser redirect) |
| `POST /saml/acs` | SAML ACS echo | public |
| `GET /v1/health` | Liveness | public |

## 5. Cross-Cutting Concerns

- **Tenant isolation**: RLS `ENABLE` + `FORCE` on every table.
- **Run recording**: every simulated interaction writes one `identity.runs` row.
- **Determinism**: a fixed P-256 key keeps the JWKS stable.

## 6. Failure Modes & Recovery

- A scene can make the provider refuse the authorization with a scripted error.
- A PKCE mismatch fails the token exchange (400).
- A missing or unknown authorization code fails the exchange (400).

## 7. Concurrency & Performance Model

The OIDC state is behind a mutex; the protocol work is otherwise pure.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. The id_token `iss` equals the configured issuer.
2. `aud` equals the client id; `exp` is in the future.
3. The nonce echoes the authorize request.
4. A PKCE mismatch fails the exchange.
5. No table has RLS without `FORCE`.

## 9. Testing Strategy

The unit tests cover the JWK shape, the signed JWT header, the PKCE RFC 7636
test vector, and the SAML response/NameID parsing.

## 10. Open Questions

- Which SAML assertion signing profile an environment needs when the platform
  starts validating signatures.

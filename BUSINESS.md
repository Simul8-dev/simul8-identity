# Simul8:Identity - Business Requirements & Functionality

> Audience: product owners, business analysts, and anyone evaluating what
> Simul8:Identity **does for the business**. For architecture read `README.md`;
> for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

- Federate logins through a simulated OIDC provider without a live IdP.
- Exercise the SAML metadata and SSO path without a live IdP.
- Script an IdP failure (denied, error) deterministically.

## 2. Business Scope (What the Service Provides)

| Capability | What it does |
|---|---|
| OIDC provider | Discovery, authorize, token, JWKS and userinfo |
| SAML provider | Metadata, IdP SSO redirect and ACS response shape |
| Scripted failures | Refuses an authorization with a chosen error |

### What the service does NOT own

| Concern | Owner |
|---|---|
| Enterprise connection storage | sentin8:auth |
| User creation and session issuance | sentin8:auth |

## 3. Business Capabilities

| Area | Business rule |
|---|---|
| Token signature | The id_token is signed by a key in the JWKS |
| Claim fidelity | The id_token carries the email, groups, roles and MFA claims |
| PKCE | The code exchange verifies the PKCE verifier |

## 4. Business Events (Outbound)

| Event | When it fires |
|---|---|
| `simul8:identity:authorization:issued` | An authorization code is issued |
| `simul8:identity:assertion:issued` | A SAML assertion is produced |

## 5. Business Rules & Invariants

1. The id_token issuer equals the configured issuer.
2. The audience equals the client id.
3. The nonce echoes the authorize request.
4. A PKCE mismatch fails the exchange.
5. Every interaction is recorded.

## 6. Target-User Roles & Use Cases

| Persona | Use case |
|---|---|
| Platform developer | Prove the enterprise login path end to end |
| QA engineer | Reproduce a federated login |
| Operator | Script a denied login for a test environment |

## 7. KPIs / Success Criteria

- A federated login completes with no live IdP.
- A scripted denial is reproducible.

## 8. Dependencies & Reliance on Other Services

| Reliance | Service |
|---|---|
| Store, RLS, outbox | PostgreSQL schema `identity` |
| Management surface | simul8::runtime |

## 9. Acceptance Criteria

1. Discovery, JWKS, authorize, token and userinfo serve the OIDC flow.
2. The id_token verifies against the simulator's JWKS.
3. A scripted failure refuses the authorization with the scripted error.

## 10. Open Business Questions

- Which social providers the platform needs beyond generic OIDC.

# Simul8:Identity

**Website: [simul8.sentin8.dev](https://simul8.sentin8.dev/)** - the product
pages, the per-service design of record, and the security model.

The enterprise identity provider outside world (IDN-1, IDN-2).

## 1. Summary

Simul8:Identity serves the outside-world identity protocols an environment
needs to federate logins without a live IdP:

- an **OpenID Connect provider**: discovery, authorization, token, JWKS and
  userinfo. The `id_token` is a real ES256 JWT signed by a key the simulator
  publishes in its JWKS, so the platform's own verifier accepts it;
- a **SAML identity provider**: metadata, the IdP SSO endpoint and the response
  shape the platform's ACS parses (`NameID` email, `InResponseTo`,
  `NotOnOrAfter`).

## 2. Motivation

`sentin8:auth`'s enterprise-connection flow is an OIDC/SAML client. Without a
live IdP there is no way to exercise the discovery, redirect, code exchange,
signature verification, nonce check and email claim path. Simul8:Identity is
that IdP as its own service, reached by pointing an enterprise connection's
`issuer_url` / `discovery_url` / `metadata_url` at it.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    AUTH["sentin8:auth (enterprise connection)"] -->|"discovery"| D["/.well-known/openid-configuration"]
    AUTH -->|"redirect"| A["/authorize"]
    AUTH -->|"code exchange"| T["/token"]
    AUTH -->|"signature verify"| J["/jwks"]
    AUTH -->|"userinfo"| U["/userinfo"]
    AUTH -->|"SAML metadata"| M["/saml/metadata"]
    AUTH -->|"SAML SSO redirect"| S["/saml/sso"]
    S -->|"SAMLResponse"| ACS["/saml/acs"]
    T --> RUN[("identity.runs")]
```

## 4. Key Traits and Data Structures

- **`OidcState`**: the P-256 signing key, the `kid`, the authorization-code
  grant map and a sequence counter.
- **`CodeGrant`**: the client, subject, email, nonce, PKCE challenge and scope
  bound to one authorization code.
- **The ES256 id_token**: signed by the simulator's key and carrying `iss`,
  `sub`, `aud`, `exp`, `iat`, `nonce`, `email`, `email_verified`, `name`,
  `groups`, `roles`, `amr` and `acr`.
- **PKCE S256**: the challenge the token endpoint verifies against the
  `code_verifier`.

## 5. Rationale, Trade-offs, and Alternatives

- **Why the code is issued immediately**: the simulated user consents at once,
  so a sandbox login completes in one round trip.
- **Why a real ES256 JWT**: the platform verifies the id_token against the
  JWKS; a fake token would skip the verification path the simulator exists to
  exercise.
- **Why a fixed signing key**: the JWKS and therefore the token verification
  stay stable across simulator restarts.

## 6. Internal Implementation & Invariants

- The id_token `iss` equals the configured issuer; `aud` equals the client id.
- The id_token `exp` is in the future; the nonce echoes the authorize request.
- A PKCE challenge that does not match the verifier fails the token exchange.
- A scripted failure scene refuses the authorization with the scripted error.
- Every interaction is recorded in the run log and audit journal.

## 7. Unresolved Questions / Future Designs

- Social OAuth provider subsets (Google, Apple) are not separate endpoints; the
  OIDC surface serves them when a connection points at it.

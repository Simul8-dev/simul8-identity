# Simul8:Identity - the enterprise identity provider outside world

The outside-world identity protocols an environment needs to federate logins
without a live identity provider.

## What it stands in for

- **An OpenID Connect provider** - discovery, authorization, token, JWKS and
  userinfo. The `id_token` is a real ES256 JWT signed by a key the simulator
  publishes in its JWKS, so the platform's own verifier accepts it; PKCE S256
  is verified against the code verifier
- **A SAML identity provider** - metadata, the IdP SSO endpoint, and the
  response shape the platform's ACS parses (`NameID` email, `InResponseTo`,
  `NotOnOrAfter`)

## How an environment adopts it

An environment's auth enterprise connection carries a `discovery_url` (or
`issuer_url` / `metadata_url`) pointing at the simulator. The consuming
service's enterprise-connection flow is unchanged.

## What it guarantees

The simulator answers only for subjects in its seeded world - it never invents
an identity. A signed `id_token` is anchored to a key published in the JWKS, so
signature verification, nonce checking and claim parsing all run for real.

## Full documentation

- [Architecture (DDD)](design)
- [Business rules (BRD)](business)
- [Security](security)
- [Overview (repo README)](/docs/reference/identity/)

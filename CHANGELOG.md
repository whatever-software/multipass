# Changelog

## Unreleased

- Tests only: `Asker` has a test of its own (no bearer,
  another scheme, a good bearer, another use).
- README only: the first example and the run lines
  wrapped to read on a phone without scrolling sideways.

## v0.1.0

The first release.

- OpenID Connect sign-in for a site:
  authorization code with PKCE (S256),
  EdDSA ID tokens checked against the
  provider's JWKS.
- The site's own signed session cookie.
- `Require(roles...)` middleware and
  `From(ctx)`.
- `Config.RoleOf` for a site that keeps
  its own roles.
- `VerifyCall` and `Asker` for short
  server-to-server tokens from the
  provider.
- A runnable example in `example/`.

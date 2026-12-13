# Changelog

## Unreleased

- **`workload`**, a package beside the sign-in client, for calling the
  Claude API with no API key through Anthropic's Workload Identity
  Federation. `Key` is an ES256 key a site keeps, serves (`JWKS`, `Mount`)
  and reads back (`Marshal`, `ParseKey`). `NewVoucher(who, …)` is the one
  setting for who vouches: `provider` (the default; a client assertion,
  RFC 7523, posted to the provider's `/oauth2/workload`) or `self` (the
  site signs the workload token itself). `Client` trades it at
  `/v1/oauth/token`, keeps the access token and renews it two minutes
  before it runs out (the kept one served through a failed renewal until
  thirty seconds before), and posts `Messages` with it as a Bearer. The
  standard library alone. Tested against stand-ins for the provider, the
  site and Anthropic, with a runnable `Example`.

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

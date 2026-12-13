# multipass

Sign people in to a Go web site through any
OpenID Connect provider.

One file, the standard library alone,
no dependencies.

## Install

```sh
go get github.com/whatever-software/multipass@v0.1.0
```

Go 1.25 or newer.

## How it works

- `Login` sends the person to the provider:
  authorization code with PKCE (S256),
  a state and a nonce, kept in a short
  signed cookie.
- `Callback` exchanges the code for an
  ID token and checks it: EdDSA signature
  against the provider's JWKS, issuer,
  audience (this site alone), expiry,
  nonce.
- Then the site keeps its own session:
  a cookie signed with its own secret.
- `Require(roles...)` guards a handler.

## Use it

```go
auth, err := multipass.New(
  multipass.Config{
    Issuer: "https://id.example.com",
    ClientID: "shop",
    RedirectURL:
      "https://shop.example.com/auth/callback",
    Secret: secret, // 32+ bytes
  })
if err != nil {
  log.Fatal(err)
}
auth.Mount(mux, "/auth")
```

`Mount` adds three routes:

- `GET /auth/login?next=/path`
- `GET /auth/callback`
- `POST /auth/logout`

Guard a page:

```go
mux.Handle("/orders",
  auth.Require("admin")(orders))
```

Inside it, who is signed in:

```go
p, _ := multipass.From(r.Context())
```

## The example

`example/` is a whole site:
a public page and an admins-only
orders page.

1. Register a client with your
   provider. Redirect URI:
   `http://localhost:8080/auth/callback`
2. Run it:

```sh
export ISSUER=https://id.example.com
export CLIENT_ID=shop
export SITE_SECRET=$(
  openssl rand -hex 32)
go run ./example
```

3. Open http://localhost:8080/orders

Settings:

| Name | Default |
|---|---|
| `ISSUER` | needed |
| `CLIENT_ID` | needed |
| `SITE_SECRET` | needed, 32+ bytes |
| `SITE_URL` | `http://localhost:8080` |
| `PORT` | `8080` |

## What the provider must do

- Publish discovery at
  `/.well-known/openid-configuration`
  and its keys (JWKS).
- Sign ID tokens with **EdDSA**
  (Ed25519, `OKP` keys) and a `kid`.
- Put the person's role on the site
  in a `role` claim — unless the site
  keeps its own roles (`RoleOf`).

## API in brief

**`Config`**

- `Issuer`, `ClientID`, `RedirectURL`:
  needed.
- `Secret`: signs the site's cookies,
  32 bytes or more.
- `Insecure`: no `Secure` flag, for
  http on localhost.
- `SessionLife`: 7 days by default.
- `CookieName`: `"siteauth"` by default;
  the flow cookie adds `_flow`.
- `HTTPClient`, `Now`: for tests.
- `RoleOf func(id string) string`:
  the site's own roles, read on every
  request. The token then needs no
  `role` claim.
- `SignedIn func(Person)`: hears each
  finished sign-in.

**`Client`**

- `New(Config) (*Client, error)`
- `Mount(mux, prefix)`
- `Login`, `Callback`, `Logout`:
  the handlers, if you route them
  yourself.
- `Person(r) (Person, bool)`:
  who is signed in.
- `Require(roles...)`: middleware.
  Signed out, a GET goes to sign in
  and comes back; other methods get
  401. The wrong role gets 403.
- `SessionCookie(Person)`: a session,
  for tests.
- `VerifyCall(ctx, token, use)`:
  checks a short server-to-server
  token from the provider for this
  site (`aud`), with a `use` claim,
  no nonce, a few minutes long at
  most, each `jti` taken once.
  Answers its `sub`.
- `Asker(use)`: `VerifyCall` over a
  request's `Authorization: Bearer`.

**`From(ctx) (Person, bool)`**:
the person `Require` let through.

**`Person`**: `ID` (the `sub`),
`Name`, `Username`
(`preferred_username`), `Role`,
`Expires`.

## What it does not do

- No RSA or ECDSA tokens: EdDSA only.
- No access or refresh tokens: it signs
  people in, it does not call APIs
  for them.
- No provider-side sign-out
  (RP-initiated logout).
- No server-side session store: the
  session is the signed cookie. A role
  from the token counts until the next
  sign-in (use `RoleOf` for at once).
- `VerifyCall` remembers used `jti`s
  in memory, per process.

## Claude with no API key (workload)

The `workload` package lets a site
call the Claude API with no API key
saved anywhere, through Anthropic's
Workload Identity Federation: a
short-lived JWT naming the site is
traded for an access token, which is
kept and renewed.

Who signs that JWT is one setting:

- `provider` (the default): the
  provider the site signs in through.
  The site proves itself with a client
  assertion (RFC 7523) signed by its
  own ES256 key, which the provider
  finds at the `jwks_uri` registered
  for the site.
- `self`: the site signs it with the
  same key and serves its key set and
  a discovery document, so it is an
  issuer of its own.

```go
key, _ := workload.ParseKey(kept)
v, _ := workload.NewVoucher(
  os.Getenv("WORKLOAD_VOUCHER"),
  workload.VoucherConfig{
    Provider: "https://id.example.com",
    ClientID: "shop",
    Self: "https://shop.example.com",
    Key: key,
  })
key.Mount(mux, "") // "" or the
// site's origin when it is "self"
c := workload.New(workload.Config{
  Voucher: v,
  Rule: "fdrl_…",
  Organization: "…",
})
reply, err := c.Messages(ctx, body)
```

Make a key once with `NewKey` and keep
`key.Marshal()` as a secret in the
site's own storage. Only
`https://api.anthropic.com` is asked,
and no redirect is followed.

## Versions

Semantic versioning. While it is v0.x,
the API may change between minor
versions; see `CHANGELOG.md`.

## License

MIT. See `LICENSE`.

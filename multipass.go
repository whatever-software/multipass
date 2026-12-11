// Package multipass is a small client a web site uses to sign people in
// through an OpenID Connect provider. It is one file of the standard library
// alone, so it can also be copied into a project as it is.
//
// The flow is OpenID Connect's authorization code with PKCE (S256):
//
//   - Login sends the person to the provider with a state, a nonce and a
//     PKCE challenge, kept meanwhile in a short signed cookie of the site's.
//   - Callback takes the code back, exchanges it with the verifier for an ID
//     token, checks its EdDSA signature against the provider's published keys
//     (fetched and kept, fetched again when a key it does not know signs),
//     its issuer, its audience (this site alone), its expiry and the nonce,
//     and starts the site's own session: a cookie signed with the site's own
//     secret, carrying who they are and their role here.
//   - Logout ends the site's session. Require(roles...) guards a handler.
//
// The site is registered with the provider first: its client id is
// ClientID, and RedirectURL must be one of the redirect URIs registered,
// exactly.
//
//	auth, err := multipass.New(multipass.Config{
//		Issuer:      "https://id.example.com",
//		ClientID:    "shop",
//		RedirectURL: "https://shop.example.com/auth/callback",
//		Secret:      []byte(os.Getenv("SESSION_SECRET")),
//	})
//	auth.Mount(mux, "/auth")  // GET /auth/login, GET /auth/callback, POST /auth/logout
//	mux.Handle("/orders", auth.Require("admin")(orders))
package multipass

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is what a site gives the client.
type Config struct {
	// Issuer is the provider's issuer URL: "https://id.example.com".
	Issuer string
	// ClientID is the site's client id at the provider: "shop".
	ClientID string
	// RedirectURL is this site's callback, exactly as registered:
	// "https://shop.example.com/auth/callback".
	RedirectURL string
	// Secret signs the site's own cookies: at least 32 bytes, the site's
	// own, never shared with the provider.
	Secret []byte
	// Insecure leaves Secure off the cookies, for http on localhost only.
	Insecure bool
	// SessionLife is how long the site's session lasts: 7 days when zero.
	// The role in it is the one the provider said at sign-in; a role taken
	// off counts at the next sign-in.
	SessionLife time.Duration
	// CookieName is the session cookie's name: "siteauth" when empty. The
	// sign-in in flight is CookieName+"_flow".
	CookieName string
	// HTTPClient asks the provider; a 10 s client when nil.
	HTTPClient *http.Client
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// RoleOf is the site's own roles: a site that keeps its own people
	// answers a person's role here by their id (the ID token's sub), read
	// at every request, so a role given or taken off counts at once. The
	// provider then need say only who the person is, and someone with no
	// role here is signed in with Role "". Nil, the role is the one the
	// provider said at sign-in (the ID token's "role" claim).
	RoleOf func(id string) string
	// SignedIn hears each sign-in that finished, with who the provider said
	// it was (a site can keep the name and username it last said).
	SignedIn func(Person)
}

// Person is who is signed in on the site.
type Person struct {
	// ID is their id at the provider (the ID token's sub).
	ID string `json:"sub"`
	// Name is the name they gave; Username their preferred_username.
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
	// Role is their role on this site: the provider's at sign-in, or
	// RoleOf's when it is set.
	Role string `json:"role"`
	// Expires is when the site's session ends.
	Expires int64 `json:"exp"`
}

// Client signs people in to one site through an OpenID provider.
type Client struct {
	cfg       Config
	loginPath string

	mu        sync.Mutex
	endpoints *endpoints
	endAt     time.Time
	keys      map[string]ed25519.PublicKey
	keysAt    time.Time
	calls     map[string]int64 // call tokens taken: jti → exp
}

type endpoints struct {
	Issuer    string `json:"issuer"`
	Authorize string `json:"authorization_endpoint"`
	Token     string `json:"token_endpoint"`
	JWKS      string `json:"jwks_uri"`
}

const (
	flowLife   = 10 * time.Minute // a sign-in has this long to come back
	leeway     = time.Minute      // clocks a little apart
	keysFresh  = time.Hour        // the keys kept this long
	keysAgain  = 10 * time.Second // an unknown kid fetches them again at most this often
	discovered = 24 * time.Hour   // the discovery document kept this long
)

// New checks the config and makes the client. Nothing is asked of the
// provider until the first sign-in.
func New(cfg Config) (*Client, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("multipass: Issuer, ClientID and RedirectURL are needed")
	}
	if len(cfg.Secret) < 32 {
		return nil, errors.New("multipass: Secret is at least 32 bytes")
	}
	if _, err := url.Parse(cfg.RedirectURL); err != nil {
		return nil, fmt.Errorf("multipass: RedirectURL: %w", err)
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.SessionLife == 0 {
		cfg.SessionLife = 7 * 24 * time.Hour
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "siteauth"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Client{cfg: cfg, loginPath: "/auth/login"}, nil
}

// Mount puts the three routes under prefix ("/auth"): GET prefix/login,
// GET prefix/callback (RedirectURL's path must be it) and POST
// prefix/logout.
func (c *Client) Mount(mux *http.ServeMux, prefix string) {
	prefix = strings.TrimRight(prefix, "/")
	c.loginPath = prefix + "/login"
	mux.HandleFunc("GET "+prefix+"/login", c.Login)
	mux.HandleFunc("GET "+prefix+"/callback", c.Callback)
	mux.HandleFunc("POST "+prefix+"/logout", c.Logout)
}

// ── signed cookies ──

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64(b)
}

func (c *Client) mac(kind, payload string) string {
	m := hmac.New(sha256.New, c.cfg.Secret)
	m.Write([]byte(kind + "\x00" + payload))
	return b64(m.Sum(nil))
}

// seal is v as a cookie value: its JSON, base64url, and an HMAC of it under
// the kind, so a flow cookie can never be read as a session.
func (c *Client) seal(kind string, v any) string {
	raw, _ := json.Marshal(v)
	p := b64(raw)
	return p + "." + c.mac(kind, p)
}

func (c *Client) open(kind, value string, v any) bool {
	p, sig, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(c.mac(kind, p))) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	return err == nil && json.Unmarshal(raw, v) == nil
}

func (c *Client) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: !c.cfg.Insecure, SameSite: http.SameSiteLaxMode}
}

// flow is a sign-in in flight.
type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"next"`
	Expires  int64  `json:"exp"`
}

// safeNext is a path on this site to come back to, or "/". No control
// character and no backslash: a browser drops a tab or a line break from a
// Location before reading it, so "/\t/evil.example" would be
// "//evil.example" there, another host.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsRune(next, '\\') {
		return "/"
	}
	for _, r := range next {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	return next
}

// sameSite is whether a write came from this site's own pages: not one the
// browser says is cross-site, and no Origin of another host.
func sameSite(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return origin != "null" && err == nil && strings.EqualFold(u.Host, r.Host)
}

// ── the provider's documents ──

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("multipass: %s: %s", u, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
}

// discover is the provider's discovery document, kept a day.
func (c *Client) discover(ctx context.Context) (*endpoints, error) {
	c.mu.Lock()
	e, at := c.endpoints, c.endAt
	c.mu.Unlock()
	if e != nil && c.cfg.Now().Sub(at) < discovered {
		return e, nil
	}
	var got endpoints
	if err := c.getJSON(ctx, c.cfg.Issuer+"/.well-known/openid-configuration", &got); err != nil {
		return nil, err
	}
	if got.Issuer != c.cfg.Issuer || got.Authorize == "" || got.Token == "" || got.JWKS == "" {
		return nil, fmt.Errorf("multipass: the discovery document names issuer %q", got.Issuer)
	}
	c.mu.Lock()
	c.endpoints, c.endAt = &got, c.cfg.Now()
	c.mu.Unlock()
	return &got, nil
}

// key is the public key the provider signs with under kid: from the keys
// kept, or — when kid is not among them and they were not fetched in the
// last minute, or they are an hour old — from the JWKS fetched again.
func (c *Client) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	c.mu.Lock()
	k, ok := c.keys[kid]
	age := c.cfg.Now().Sub(c.keysAt)
	c.mu.Unlock()
	if ok && age < keysFresh {
		return k, nil
	}
	if !ok && c.keys != nil && age < keysAgain {
		return nil, fmt.Errorf("multipass: no key %q", kid)
	}
	e, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct{ Kty, Crv, X, Kid, Alg string } `json:"keys"`
	}
	if err := c.getJSON(ctx, e.JWKS, &set); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, j := range set.Keys {
		x, err := base64.RawURLEncoding.DecodeString(j.X)
		if j.Kty != "OKP" || j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize || j.Kid == "" {
			continue
		}
		keys[j.Kid] = ed25519.PublicKey(x)
	}
	c.mu.Lock()
	c.keys, c.keysAt = keys, c.cfg.Now()
	c.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("multipass: no key %q", kid)
}

// verify checks an ID token the provider signed for this site and answers
// what it says of the person.
func (c *Client) verify(ctx context.Context, token, nonce string) (Person, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Person{}, errors.New("multipass: not a JWT")
	}
	var head struct{ Alg, Kid string }
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(raw, &head) != nil {
		return Person{}, errors.New("multipass: a bad header")
	}
	if head.Alg != "EdDSA" || head.Kid == "" {
		return Person{}, fmt.Errorf("multipass: alg %q, want EdDSA with a kid", head.Alg)
	}
	k, err := c.key(ctx, head.Kid)
	if err != nil {
		return Person{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(k, []byte(parts[0]+"."+parts[1]), sig) {
		return Person{}, errors.New("multipass: the signature does not verify")
	}
	var cl struct {
		Iss      string          `json:"iss"`
		Sub      string          `json:"sub"`
		Aud      json.RawMessage `json:"aud"`
		Exp      int64           `json:"exp"`
		Iat      int64           `json:"iat"`
		Nonce    string          `json:"nonce"`
		Name     string          `json:"name"`
		Username string          `json:"preferred_username"`
		Role     string          `json:"role"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &cl) != nil {
		return Person{}, errors.New("multipass: bad claims")
	}
	var aud []string
	if json.Unmarshal(cl.Aud, &aud) != nil {
		var one string
		if json.Unmarshal(cl.Aud, &one) != nil {
			return Person{}, errors.New("multipass: bad aud")
		}
		aud = []string{one}
	}
	now := c.cfg.Now()
	switch {
	case cl.Iss != c.cfg.Issuer:
		return Person{}, fmt.Errorf("multipass: issuer %q", cl.Iss)
	case len(aud) != 1 || aud[0] != c.cfg.ClientID:
		return Person{}, fmt.Errorf("multipass: audience %v is not %s alone", aud, c.cfg.ClientID)
	case now.After(time.Unix(cl.Exp, 0).Add(leeway)):
		return Person{}, errors.New("multipass: the token has expired")
	case time.Unix(cl.Iat, 0).After(now.Add(leeway)):
		return Person{}, errors.New("multipass: the token is from the future")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(cl.Nonce), []byte(nonce)) != 1:
		return Person{}, errors.New("multipass: the nonce does not match")
	case cl.Sub == "" || (cl.Role == "" && c.cfg.RoleOf == nil):
		return Person{}, errors.New("multipass: no subject or role")
	}
	return Person{ID: cl.Sub, Name: cl.Name, Username: cl.Username, Role: cl.Role}, nil
}

// callMost is the longest a call token may last (a minute is plenty): one
// longer is refused, so a token is good for one request's time.
const callMost = 5 * time.Minute

// VerifyCall checks a server-to-server call from the provider: a short
// token it signed for this site alone (aud), for use (say "people", in its
// "use" claim), with no nonce, under the keys it signs people in with. It
// answers who asks (sub): the provider acts for them. A token is taken once
// (its jti) within its life.
func (c *Client) VerifyCall(ctx context.Context, token, use string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || use == "" {
		return "", errors.New("multipass: not a call token")
	}
	var head struct{ Alg, Kid string }
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(raw, &head) != nil {
		return "", errors.New("multipass: a bad header")
	}
	if head.Alg != "EdDSA" || head.Kid == "" {
		return "", fmt.Errorf("multipass: alg %q, want EdDSA with a kid", head.Alg)
	}
	k, err := c.key(ctx, head.Kid)
	if err != nil {
		return "", err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(k, []byte(parts[0]+"."+parts[1]), sig) {
		return "", errors.New("multipass: the signature does not verify")
	}
	var cl struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Aud   json.RawMessage `json:"aud"`
		Exp   int64           `json:"exp"`
		Iat   int64           `json:"iat"`
		Use   string          `json:"use"`
		Jti   string          `json:"jti"`
		Nonce *string         `json:"nonce"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &cl) != nil {
		return "", errors.New("multipass: bad claims")
	}
	var aud string
	if json.Unmarshal(cl.Aud, &aud) != nil {
		return "", errors.New("multipass: aud is this site alone")
	}
	now := c.cfg.Now()
	switch {
	case cl.Iss != c.cfg.Issuer:
		return "", fmt.Errorf("multipass: issuer %q", cl.Iss)
	case aud != c.cfg.ClientID:
		return "", fmt.Errorf("multipass: audience %q is not %s", aud, c.cfg.ClientID)
	case cl.Use != use:
		return "", fmt.Errorf("multipass: a token for %q, not %q", cl.Use, use)
	case cl.Nonce != nil:
		return "", errors.New("multipass: an ID token is not a call")
	case now.After(time.Unix(cl.Exp, 0).Add(leeway)):
		return "", errors.New("multipass: the token has expired")
	case time.Unix(cl.Iat, 0).After(now.Add(leeway)):
		return "", errors.New("multipass: the token is from the future")
	case cl.Exp-cl.Iat > int64(callMost/time.Second) || cl.Exp < cl.Iat:
		return "", errors.New("multipass: a call token lasts minutes at most")
	case cl.Sub == "" || cl.Jti == "" || len(cl.Jti) > 128:
		return "", errors.New("multipass: no subject or jti")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls == nil {
		c.calls = map[string]int64{}
	}
	for j, exp := range c.calls {
		if now.Unix() > exp+int64(leeway/time.Second) {
			delete(c.calls, j)
		}
	}
	if _, seen := c.calls[cl.Jti]; seen {
		return "", errors.New("multipass: that call token was used")
	}
	c.calls[cl.Jti] = cl.Exp
	return cl.Sub, nil
}

// Asker is VerifyCall over a request's bearer token, for use.
func (c *Client) Asker(use string) func(r *http.Request) (string, error) {
	return func(r *http.Request) (string, error) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			return "", errors.New("multipass: no bearer token")
		}
		return c.VerifyCall(r.Context(), strings.TrimPrefix(h, "Bearer "), use)
	}
}

// ── the routes ──

// Login sends the person to the provider to sign in, coming back to ?next=
// (a path on this site; "/" otherwise).
func (c *Client) Login(w http.ResponseWriter, r *http.Request) {
	e, err := c.discover(r.Context())
	if err != nil {
		http.Error(w, "Signing in is not working just now. Try again in a moment.", http.StatusBadGateway)
		return
	}
	f := flow{State: random(16), Nonce: random(16), Verifier: random(32), Next: safeNext(r.URL.Query().Get("next")),
		Expires: c.cfg.Now().Add(flowLife).Unix()}
	sum := sha256.Sum256([]byte(f.Verifier))
	http.SetCookie(w, c.cookie(c.cfg.CookieName+"_flow", c.seal("flow", f), int(flowLife/time.Second)))
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.cfg.ClientID}, "redirect_uri": {c.cfg.RedirectURL},
		"scope": {"openid profile"}, "state": {f.State}, "nonce": {f.Nonce},
		"code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"},
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, e.Authorize+"?"+q.Encode(), http.StatusFound)
}

// Callback is where the provider sends the person back: the code is
// exchanged, the ID token checked, and the site's session started.
func (c *Client) Callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var f flow
	fc, err := r.Cookie(c.cfg.CookieName + "_flow")
	http.SetCookie(w, c.cookie(c.cfg.CookieName+"_flow", "", -1)) // one use
	if err != nil || !c.open("flow", fc.Value, &f) || c.cfg.Now().Unix() > f.Expires {
		http.Error(w, "That sign-in has run out. Try again.", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		http.Error(w, "That sign-in is not this browser's. Try again.", http.StatusBadRequest)
		return
	}
	if iss := q.Get("iss"); iss != "" && iss != c.cfg.Issuer {
		http.Error(w, "That sign-in came from somewhere else.", http.StatusBadRequest)
		return
	}
	if q.Get("error") != "" {
		http.Error(w, "Signing in did not finish.", http.StatusUnauthorized)
		return
	}
	e, err := c.discover(r.Context())
	if err != nil {
		http.Error(w, "Signing in is not working just now. Try again in a moment.", http.StatusBadGateway)
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {c.cfg.ClientID},
		"redirect_uri": {c.cfg.RedirectURL}, "code_verifier": {f.Verifier}}
	req, _ := http.NewRequestWithContext(r.Context(), "POST", e.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		http.Error(w, "Signing in is not working just now. Try again in a moment.", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&tok) != nil || tok.IDToken == "" {
		http.Error(w, "Signing in did not finish. Try again.", http.StatusUnauthorized)
		return
	}
	p, err := c.verify(r.Context(), tok.IDToken, f.Nonce)
	if err != nil {
		http.Error(w, "Signing in did not finish. Try again.", http.StatusUnauthorized)
		return
	}
	if c.cfg.RoleOf != nil {
		p.Role = "" // the site's, read at each request
	}
	http.SetCookie(w, c.SessionCookie(p))
	if c.cfg.SignedIn != nil {
		c.cfg.SignedIn(p)
	}
	http.Redirect(w, r, f.Next, http.StatusSeeOther)
}

// Logout ends the site's session (POST, so another site cannot sign you
// out with a link, and refused from another site's form). The provider's
// own sign-in is left as it is.
func (c *Client) Logout(w http.ResponseWriter, r *http.Request) {
	if !sameSite(r) {
		http.Error(w, "Sign out from the site itself.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, c.cookie(c.cfg.CookieName, "", -1))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// SessionCookie is the site's session for p, as Callback sets it, lasting
// SessionLife from now: for a site's own tests, and anything else that
// must start a session it has already checked.
func (c *Client) SessionCookie(p Person) *http.Cookie {
	p.Expires = c.cfg.Now().Add(c.cfg.SessionLife).Unix()
	return c.cookie(c.cfg.CookieName, c.seal("session", p), int(c.cfg.SessionLife/time.Second))
}

// Person is who is signed in on the site, from its own session cookie. With
// RoleOf, Role is the site's own, read now.
func (c *Client) Person(r *http.Request) (Person, bool) {
	ck, err := r.Cookie(c.cfg.CookieName)
	var p Person
	if err != nil || !c.open("session", ck.Value, &p) || p.ID == "" || c.cfg.Now().Unix() > p.Expires {
		return Person{}, false
	}
	if c.cfg.RoleOf != nil {
		p.Role = c.cfg.RoleOf(p.ID)
	}
	return p, true
}

type ctxKey struct{}

// From is the person Require let through, inside the handler it guards.
func From(ctx context.Context) (Person, bool) {
	p, ok := ctx.Value(ctxKey{}).(Person)
	return p, ok
}

// Require lets through someone signed in on the site whose role is one of
// roles (any role at all when none is named). Signed out, a GET goes to the
// sign-in and comes back; anything else is 401. Signed in without the role
// is 403.
func (c *Client) Require(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := c.Person(r)
			if !ok {
				if r.Method == http.MethodGet || r.Method == http.MethodHead {
					http.Redirect(w, r, c.loginPath+"?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
					return
				}
				http.Error(w, "Sign in first.", http.StatusUnauthorized)
				return
			}
			if (len(roles) > 0 && !slices.Contains(roles, p.Role)) || (len(roles) == 0 && p.Role == "" && c.cfg.RoleOf != nil) {
				http.Error(w, "You don't have access here.", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
		})
	}
}

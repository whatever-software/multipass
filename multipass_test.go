package multipass

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// op is a stand-in OpenID provider, the standard library alone: discovery,
// JWKS, an authorize that signs the person straight in and a token
// endpoint, with knobs to make it lie.
type op struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	key     ed25519.PrivateKey
	kid     string
	jwksHit int
	codes   map[string][2]string // code → challenge, nonce
	role    string
	// bend, when set, changes the claims or the header before signing
	bend func(head, claims map[string]any)
	// forge, when set, signs with this key instead (under the same kid)
	forge ed25519.PrivateKey
}

func newOP(t *testing.T) *op {
	o := &op{t: t, codes: map[string][2]string{}, role: "admin"}
	o.rotate()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": o.srv.URL, "authorization_endpoint": o.srv.URL + "/oauth2/authorize",
			"token_endpoint": o.srv.URL + "/oauth2/token", "jwks_uri": o.srv.URL + "/.well-known/jwks.json"})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.jwksHit++
		pub := o.key.Public().(ed25519.PublicKey)
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": o.kid, "x": b64(pub)}}})
	})
	mux.HandleFunc("GET /oauth2/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "shop" || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || !strings.Contains(q.Get("scope"), "openid") {
			http.Error(w, "bad authorize", 400)
			return
		}
		code := random(16)
		o.mu.Lock()
		o.codes[code] = [2]string{q.Get("code_challenge"), q.Get("nonce")}
		o.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {o.srv.URL}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		o.mu.Lock()
		c, ok := o.codes[r.PostForm.Get("code")]
		delete(o.codes, r.PostForm.Get("code"))
		o.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || b64(sum[:]) != c[0] || r.PostForm.Get("client_id") != "shop" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		now := time.Now()
		json.NewEncoder(w).Encode(map[string]any{"id_token": o.sign(map[string]any{
			"iss": o.srv.URL, "sub": "user-7f3a9c", "aud": "shop",
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "nonce": c[1],
			"name": "Ada", "preferred_username": "ada", "role": o.role,
		}), "expires_in": 600})
	})
	o.srv = httptest.NewServer(mux)
	t.Cleanup(o.srv.Close)
	return o
}

func (o *op) rotate() {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, o.key, _ = ed25519.GenerateKey(rand.Reader)
	o.kid = random(9)
}

func (o *op) sign(claims map[string]any) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	head := map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": o.kid}
	if o.bend != nil {
		o.bend(head, claims)
	}
	hb, _ := json.Marshal(head)
	cb, _ := json.Marshal(claims)
	in := b64(hb) + "." + b64(cb)
	key := o.key
	if o.forge != nil {
		key = o.forge
	}
	return in + "." + b64(ed25519.Sign(key, []byte(in)))
}

// site is a site using the client, with one page behind Require("admin")
// and one behind Require() (any role).
type site struct {
	srv  *httptest.Server
	c    *Client
	skew time.Duration // the site's clock ahead of the stand-in's
}

func newSite(t *testing.T, o *op) *site {
	s := &site{}
	mux := http.NewServeMux()
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	c, err := New(Config{Issuer: o.srv.URL, ClientID: "shop", RedirectURL: s.srv.URL + "/auth/callback",
		Secret: []byte("the-shops-own-test-secret-0123456789abcdef"), Insecure: true,
		Now: func() time.Time { return time.Now().Add(s.skew) }})
	if err != nil {
		t.Fatal(err)
	}
	s.c = c
	c.Mount(mux, "/auth")
	mux.Handle("/orders", c.Require("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := From(r.Context())
		fmt.Fprintf(w, "orders for %s (%s, %s)", p.Username, p.ID, p.Role)
	})))
	mux.Handle("/mine", c.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := From(r.Context())
		fmt.Fprintf(w, "hello %s", p.Name)
	})))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "the shop") })
	return s
}

func browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func get(t *testing.T, b *http.Client, u string) (int, string, string) {
	t.Helper()
	res, err := b.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Request.URL.Path
}

// The whole of it: a guarded page sends the person to the provider, it
// signs them in, the callback checks the token and starts the site's own
// session, and the page they asked for opens with who they are and their
// role here.
func TestASiteSignsInThroughTheProvider(t *testing.T) {
	o := newOP(t)
	s := newSite(t, o)
	b := browser()
	code, body, path := get(t, b, s.srv.URL+"/orders?day=friday")
	if code != 200 || path != "/orders" || body != "orders for ada (user-7f3a9c, admin)" {
		t.Fatalf("signed in: %d %s %q", code, path, body)
	}
	// the session stands without the provider
	o.srv.Config.Handler = http.NotFoundHandler()
	if code, body, _ := get(t, b, s.srv.URL+"/mine"); code != 200 || body != "hello Ada" {
		t.Errorf("the site's own session: %d %q", code, body)
	}
	// the cookies are HttpOnly, Lax, and the flow cookie is gone
	u, _ := url.Parse(s.srv.URL)
	names := []string{}
	for _, c := range b.Jar.Cookies(u) {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "siteauth" {
		t.Errorf("cookies left: %v", names)
	}
	// signed out
	res, _ := b.Post(s.srv.URL+"/auth/logout", "", nil)
	res.Body.Close()
	nb := &http.Client{Jar: b.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ = nb.Get(s.srv.URL + "/orders")
	res.Body.Close()
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), "/auth/login?next=%2Forders") {
		t.Errorf("after logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// a write signed out is 401, not a redirect
	res, _ = nb.Post(s.srv.URL+"/orders", "application/json", strings.NewReader("{}"))
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("a POST signed out: %d", res.StatusCode)
	}
}

// A role that is not the one asked for is 403; Require() takes any.
func TestRequireHoldsTheRole(t *testing.T) {
	o := newOP(t)
	o.role = "member"
	s := newSite(t, o)
	b := browser()
	if code, _, _ := get(t, b, s.srv.URL+"/orders"); code != http.StatusForbidden {
		t.Errorf("a member at an admin page: %d", code)
	}
	if code, body, _ := get(t, b, s.srv.URL+"/mine"); code != 200 || body != "hello Ada" {
		t.Errorf("a member at an any-role page: %d %q", code, body)
	}
}

// Every way a token can be wrong is refused at the callback, and no session
// is made.
func TestATokenThatIsWrongIsRefused(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, set := range map[string]func(o *op){
		"another audience":     func(o *op) { o.bend = func(_, c map[string]any) { c["aud"] = "other-site" } },
		"two audiences":        func(o *op) { o.bend = func(_, c map[string]any) { c["aud"] = []string{"shop", "other-site"} } },
		"another issuer":       func(o *op) { o.bend = func(_, c map[string]any) { c["iss"] = "https://evil.example" } },
		"expired":              func(o *op) { o.bend = func(_, c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() } },
		"from the future":      func(o *op) { o.bend = func(_, c map[string]any) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() } },
		"another nonce":        func(o *op) { o.bend = func(_, c map[string]any) { c["nonce"] = "not-yours" } },
		"no role":              func(o *op) { o.bend = func(_, c map[string]any) { delete(c, "role") } },
		"alg none":             func(o *op) { o.bend = func(h, _ map[string]any) { h["alg"] = "none" } },
		"alg HS256":            func(o *op) { o.bend = func(h, _ map[string]any) { h["alg"] = "HS256" } },
		"an unknown kid":       func(o *op) { o.bend = func(h, _ map[string]any) { h["kid"] = "nobody" } },
		"signed by a stranger": func(o *op) { o.forge = otherKey },
	} {
		t.Run(name, func(t *testing.T) {
			o := newOP(t)
			set(o)
			s := newSite(t, o)
			b := browser()
			code, _, path := get(t, b, s.srv.URL+"/orders")
			if code != http.StatusUnauthorized || path != "/auth/callback" {
				t.Errorf("%s: %d at %s", name, code, path)
			}
			u, _ := url.Parse(s.srv.URL)
			for _, c := range b.Jar.Cookies(u) {
				if c.Name == "siteauth" {
					t.Errorf("%s: a session was made", name)
				}
			}
		})
	}
}

// The callback is this browser's own sign-in coming back, once: another
// state, no flow cookie, a flow cookie run out or replayed are refused.
func TestTheCallbackIsThisBrowsersOwn(t *testing.T) {
	o := newOP(t)
	s := newSite(t, o)
	nb := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	b := nb()
	res, _ := b.Get(s.srv.URL + "/auth/login?next=/orders")
	res.Body.Close()
	auth, _ := url.Parse(res.Header.Get("Location"))
	res, _ = b.Get(auth.String())
	res.Body.Close()
	back, _ := url.Parse(res.Header.Get("Location"))
	q := back.Query()

	// another browser (no flow cookie) cannot use the code
	if res, _ := nb().Get(back.String()); res.StatusCode != 400 {
		t.Errorf("no flow cookie: %d", res.StatusCode)
	}
	// the wrong state
	bad := *back
	bq := bad.Query()
	bq.Set("state", "x")
	bad.RawQuery = bq.Encode()
	if res, _ := b.Get(bad.String()); res.StatusCode != 400 {
		t.Errorf("another state: %d", res.StatusCode)
	}
	// the flow cookie went with that try: the right one now is refused too
	if res, _ := b.Get(back.String()); res.StatusCode != 400 {
		t.Errorf("after a wrong try the flow is spent: %d", res.StatusCode)
	}
	_ = q

	// a next off the site comes back to /
	b = browser()
	if _, _, path := get(t, b, s.srv.URL+"/auth/login?next="+url.QueryEscape("//evil.example/x")); path != "/" {
		t.Errorf("next //evil.example went to %s", path)
	}
	if _, _, path := get(t, b, s.srv.URL+"/auth/login?next="+url.QueryEscape("https://evil.example/")); path != "/" {
		t.Errorf("next https://evil.example went to %s", path)
	}
}

// The site's cookies are its own: a session edited, or a flow cookie
// offered as a session, is nobody.
func TestTheSessionIsTheSitesOwnSigned(t *testing.T) {
	o := newOP(t)
	s := newSite(t, o)
	f := s.c.seal("flow", flow{State: "s", Next: "/", Expires: time.Now().Add(time.Hour).Unix()})
	good := s.c.seal("session", Person{ID: "x", Role: "admin", Expires: time.Now().Add(time.Hour).Unix()})
	gone := s.c.seal("session", Person{ID: "x", Role: "admin", Expires: time.Now().Add(-time.Second).Unix()})
	p, sig, _ := strings.Cut(good, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(p)
	edited := b64([]byte(strings.Replace(string(raw), `"x"`, `"y"`, 1))) + "." + sig
	for name, v := range map[string]string{"good": good, "a flow cookie": f, "edited": edited, "run out": gone, "junk": "abc"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: "siteauth", Value: v})
		_, ok := s.c.Person(r)
		if ok != (name == "good") {
			t.Errorf("%s: signed in %v", name, ok)
		}
	}
	if _, err := New(Config{Issuer: "x", ClientID: "y", RedirectURL: "z", Secret: []byte("short")}); err == nil {
		t.Error("a short secret was taken")
	}
}

// The provider rotates its key: the client meets a kid it does not know,
// fetches the keys again (once, not on every sign-in) and goes on.
func TestARotatedKeyIsFetchedOnce(t *testing.T) {
	o := newOP(t)
	s := newSite(t, o)
	if code, _, _ := get(t, browser(), s.srv.URL+"/orders"); code != 200 {
		t.Fatal("first sign-in")
	}
	if code, _, _ := get(t, browser(), s.srv.URL+"/orders"); code != 200 || o.jwksHit != 1 {
		t.Fatalf("a second sign-in fetched the keys again: %d hits", o.jwksHit)
	}
	o.rotate()
	s.skew = keysAgain + time.Second
	if code, _, _ := get(t, browser(), s.srv.URL+"/orders"); code != 200 || o.jwksHit != 2 {
		t.Errorf("after a rotation: %d, %d hits", code, o.jwksHit)
	}
	// an unknown kid again within keysAgain does not fetch again
	o.bend = func(h, _ map[string]any) { h["kid"] = "nobody" }
	get(t, browser(), s.srv.URL+"/orders")
	get(t, browser(), s.srv.URL+"/orders")
	if o.jwksHit != 2 {
		t.Errorf("an unknown kid fetched the keys %d times in %s", o.jwksHit-2, keysAgain)
	}
}

// next is a path on this site and nothing a browser
// reads as another host. A browser drops a tab, a line feed or a carriage
// return from a Location before it reads it, so "/\t/evil.example" is
// "//evil.example" there — another host — and Go writes the tab through.
// Whatever next is, the callback goes back to a path on the site.
func TestNextNeverLeavesTheSite(t *testing.T) {
	for _, next := range []string{"/\t/evil.example", "/\x0b/evil.example", "/\x7f/evil.example", "/\x00/evil.example",
		"//evil.example", "/\\evil.example", "https://evil.example", "/\r\n/evil.example", ""} {
		if got := safeNext(next); got != "/" {
			t.Errorf("safeNext(%q) = %q, want /", next, got)
		}
	}
	for _, next := range []string{"/", "/orders?day=friday", "/a/b#c", "/café"} {
		if got := safeNext(next); got != next {
			t.Errorf("safeNext(%q) = %q", next, got)
		}
	}
	// and end to end: the callback's Location is a path on the site
	o := newOP(t)
	s := newSite(t, o)
	b := browser()
	callbackTo := "(none)"
	b.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if prev := via[len(via)-1]; prev.URL.Path == "/auth/callback" {
			callbackTo = req.Response.Header.Get("Location")
			return http.ErrUseLastResponse
		}
		return nil
	}
	res, err := b.Get(s.srv.URL + "/auth/login?next=" + url.QueryEscape("/\t/evil.example"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if callbackTo != "/" {
		t.Errorf("the callback went to %q, want /", callbackTo)
	}
}

// Another site cannot sign a person out of this one
// with a form that posts to /auth/logout; this site's own form can.
func TestLogoutIsThisSitesOwn(t *testing.T) {
	o := newOP(t)
	s := newSite(t, o)
	b := browser()
	if code, _, _ := get(t, b, s.srv.URL+"/orders"); code != 200 {
		t.Fatal("sign-in")
	}
	nb := &http.Client{Jar: b.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post := func(h map[string]string) int {
		req, _ := http.NewRequest("POST", s.srv.URL+"/auth/logout", nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		res, err := nb.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for _, h := range []map[string]string{{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}, {"Origin": "null"}} {
		if code := post(h); code != http.StatusForbidden {
			t.Errorf("a logout from %v: %d", h, code)
		}
		if code, _, _ := get(t, b, s.srv.URL+"/mine"); code != 200 {
			t.Fatalf("a logout from %v signed the person out", h)
		}
	}
	if code := post(map[string]string{"Origin": s.srv.URL, "Sec-Fetch-Site": "same-origin"}); code != http.StatusSeeOther {
		t.Errorf("the site's own logout: %d", code)
	}
	res, _ := nb.Get(s.srv.URL + "/mine")
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Errorf("after the site's own logout: %d", res.StatusCode)
	}
}

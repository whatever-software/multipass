package workload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// world answers requests by host from handlers, in the process, and
// refuses any other host: nothing in these tests leaves the machine.
type world map[string]http.Handler

func (w world) RoundTrip(r *http.Request) (*http.Response, error) {
	h, ok := w[r.URL.Host]
	if !ok {
		return nil, errors.New("no such host in the test: " + r.URL.Host)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func (w world) client() *http.Client { return &http.Client{Transport: w} }

// verify checks a compact JWS against the key set at jwksURL, fetched
// through c, and answers its claims, or nil.
func verify(c *http.Client, token, jwksURL string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	var head map[string]string
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if json.Unmarshal(hb, &head) != nil || head["alg"] != "ES256" || head["kid"] == "" {
		return nil
	}
	res, err := c.Get(jwksURL)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var set struct{ Keys []map[string]string }
	raw, _ := io.ReadAll(res.Body)
	json.Unmarshal(raw, &set)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	for _, k := range set.Keys {
		if k["kid"] != head["kid"] || k["kty"] != "EC" || len(sig) != 64 {
			continue
		}
		x, _ := base64.RawURLEncoding.DecodeString(k["x"])
		y, _ := base64.RawURLEncoding.DecodeString(k["y"])
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil
		}
		var claims map[string]any
		cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
		json.Unmarshal(cb, &claims)
		return claims
	}
	return nil
}

// stand is a stand-in world: the shop (its key served), its provider (which
// vouches for it by the shop's key) and Anthropic (which trusts either
// issuer by discovery, as a federation rule would, and answers Messages
// only to the access tokens it handed out).
type stand struct {
	w        world
	shopKey  *Key
	idKey    *Key
	mu       sync.Mutex
	jtis     map[string]bool
	seen     []map[string]any // the workload tokens Anthropic took
	issued   map[string]bool
	exchange int
	status   int // the Messages answer's status; 0 is 200
}

const (
	rule = "fdrl_example"
	org  = "00000000-0000-4000-8000-000000000000"
)

func newStand() *stand {
	shopKey, _ := NewKey()
	idKey, _ := NewKey()
	s := &stand{w: world{}, shopKey: shopKey, idKey: idKey, jtis: map[string]bool{}, issued: map[string]bool{}}

	shop := http.NewServeMux()
	shopKey.Mount(shop, "https://shop.example.com")
	s.w["shop.example.com"] = shop

	id := http.NewServeMux()
	idKey.Mount(id, "https://id.example.com")
	id.HandleFunc("POST "+WorkloadPath, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		c := verify(s.w.client(), r.PostForm.Get("client_assertion"), "https://shop.example.com/.well-known/jwks.json")
		if r.PostForm.Get("client_assertion_type") != assertionType || c == nil || c["iss"] != "shop" || c["sub"] != "shop" ||
			c["aud"] != "https://id.example.com"+WorkloadPath || !s.fresh(c) {
			http.Error(w, `{"error":"invalid_client"}`, 401)
			return
		}
		now := time.Now()
		tok, _ := idKey.sign(map[string]any{"iss": "https://id.example.com", "sub": "site:shop", "aud": Audience,
			"iat": now.Unix(), "exp": now.Add(30 * time.Minute).Unix(), "jti": randomID()})
		json.NewEncoder(w).Encode(map[string]any{"workload_token": tok, "expires_in": 1800})
	})
	s.w["id.example.com"] = id

	api := http.NewServeMux()
	api.HandleFunc("POST /v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if in["grant_type"] != jwtBearer || in["federation_rule_id"] != rule || in["organization_id"] != org {
			http.Error(w, `{"type":"error","error":{"type":"invalid_request_error"}}`, 400)
			return
		}
		c := s.anthropicChecks(in["assertion"])
		if c == nil {
			http.Error(w, `{"type":"error","error":{"type":"authentication_error","message":"Authentication failed"}}`, 401)
			return
		}
		s.mu.Lock()
		s.exchange++
		tok := fmt.Sprintf("sk-ant-oat01-example-%d", s.exchange)
		s.issued[tok] = true
		s.seen = append(s.seen, c)
		s.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 600})
	})
	api.HandleFunc("POST /v1/messages", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		ok := s.issued[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] && r.Header.Get("anthropic-version") == Version
		status := s.status
		s.mu.Unlock()
		if !ok {
			http.Error(w, `{"type":"error"}`, 401)
			return
		}
		if status != 0 {
			w.Header().Set("request-id", "req_example")
			http.Error(w, `{"type":"error","error":{"message":"words from the body"}}`, status)
			return
		}
		w.Write([]byte(`{"content":[{"type":"text","text":"Hello"}],"stop_reason":"end_turn"}`))
	})
	s.w["api.anthropic.com"] = api
	return s
}

// fresh is whether c's jti is new and its times are now.
func (s *stand) fresh(c map[string]any) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	jti, _ := c["jti"].(string)
	iat, _ := c["iat"].(float64)
	exp, _ := c["exp"].(float64)
	now := time.Now().Unix()
	if jti == "" || s.jtis[jti] || int64(iat) > now+30 || int64(exp) < now-30 {
		return false
	}
	s.jtis[jti] = true
	return true
}

// anthropicChecks is the workload token's claims if it passes: its issuer
// is one the rule trusts, found by discovery, the signature its key's, the
// sub a site's, the aud Anthropic's, the jti new.
func (s *stand) anthropicChecks(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	var c map[string]any
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(cb, &c)
	iss, _ := c["iss"].(string)
	if iss != "https://id.example.com" && iss != "https://shop.example.com" {
		return nil
	}
	res, err := s.w.client().Get(iss + "/.well-known/openid-configuration")
	if err != nil {
		return nil
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	json.NewDecoder(res.Body).Decode(&doc)
	res.Body.Close()
	if doc.Issuer != iss {
		return nil
	}
	c = verify(s.w.client(), token, doc.JWKSURI)
	if c == nil || c["sub"] != "site:shop" || c["aud"] != Audience || !s.fresh(c) {
		return nil
	}
	return c
}

func (s *stand) voucher(t testing.TB, who string) Voucher {
	v, err := NewVoucher(who, VoucherConfig{Provider: "https://id.example.com", ClientID: "shop", Self: "https://shop.example.com", Key: s.shopKey, HTTP: s.w.client()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var hello = []byte(`{"model":"claude-haiku-4-5","max_tokens":16,"messages":[{"role":"user","content":"Say hello"}]}`)

// Either voucher gets the site in: the provider's word, or its own.
func TestEitherVoucherGetsTheSiteIn(t *testing.T) {
	for who, iss := range map[string]string{"": "https://id.example.com", "provider": "https://id.example.com", "self": "https://shop.example.com"} {
		s := newStand()
		c := New(Config{Voucher: s.voucher(t, who), Rule: rule, Organization: org, HTTP: s.w.client()})
		raw, err := c.Messages(context.Background(), hello)
		if err != nil || !strings.Contains(string(raw), "Hello") {
			t.Fatalf("%q: %v %s", who, err, raw)
		}
		if len(s.seen) != 1 || s.seen[0]["iss"] != iss || s.seen[0]["sub"] != "site:shop" {
			t.Errorf("%q: Anthropic took %v", who, s.seen)
		}
	}
}

// The access token is kept, renewed two minutes before it runs out with a
// fresh workload token, and served through a failed renewal until thirty
// seconds before.
func TestTheAccessTokenIsKeptAndRenewed(t *testing.T) {
	s := newStand()
	at := time.Now()
	c := New(Config{Voucher: s.voucher(t, "self"), Rule: rule, Organization: org, HTTP: s.w.client(), Now: func() time.Time { return at }})
	ctx := context.Background()
	c.Messages(ctx, hello)
	at = at.Add(7 * time.Minute)
	c.Messages(ctx, hello)
	if s.exchange != 1 {
		t.Errorf("within its life: %d exchanges", s.exchange)
	}
	at = at.Add(90 * time.Second)
	if _, err := c.Messages(ctx, hello); err != nil || s.exchange != 2 {
		t.Errorf("renewal: %v, %d exchanges", err, s.exchange)
	}
	delete(s.w, "api.anthropic.com") // the endpoint gone
	keep := c.token
	at = at.Add(9 * time.Minute)
	if tok, err := c.AccessToken(ctx); err != nil || tok != keep {
		t.Errorf("a failed renewal with time left: %v", err)
	}
	at = at.Add(time.Minute)
	if _, err := c.AccessToken(ctx); err == nil {
		t.Error("a failed renewal past the end gave a token")
	}
}

// What goes wrong says a status, never the body, the token or the
// assertion; a redirect is answered, never followed.
func TestAnErrorSaysNoSecret(t *testing.T) {
	s := newStand()
	s.status = 500
	c := New(Config{Voucher: s.voucher(t, ""), Rule: rule, Organization: org, HTTP: s.w.client()})
	_, err := c.Messages(context.Background(), hello)
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "req_example") ||
		strings.Contains(err.Error(), "words from the body") || strings.Contains(err.Error(), "sk-ant-") {
		t.Errorf("a 500: %v", err)
	}

	s = newStand()
	c = New(Config{Voucher: s.voucher(t, ""), Rule: "fdrl_other", Organization: org, HTTP: s.w.client()})
	if _, err := c.Messages(context.Background(), hello); err == nil || !strings.Contains(err.Error(), "400") || strings.Contains(err.Error(), "eyJ") {
		t.Errorf("a refused exchange: %v", err)
	}

	s = newStand()
	s.w["id.example.com"] = http.RedirectHandler("https://elsewhere.example/steal", http.StatusTemporaryRedirect)
	if _, err := s.voucher(t, "").Token(context.Background()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("a redirect from the provider: %v", err)
	}
}

// A key round-trips through what is kept, and a kept key that is not its
// id's is refused.
func TestAKeyIsKeptAndReadBack(t *testing.T) {
	k, _ := NewKey()
	back, err := ParseKey(k.Marshal())
	if err != nil || back.ID() != k.ID() || string(back.JWKS()) != string(k.JWKS()) {
		t.Fatalf("round trip: %v", err)
	}
	var kk keptKey
	json.Unmarshal(k.Marshal(), &kk)
	kk.Kid = "someone-else"
	raw, _ := json.Marshal(kk)
	if _, err := ParseKey(raw); err == nil {
		t.Error("a key under another id was read")
	}
	if strings.Contains(string(k.JWKS()), `"d"`) {
		t.Error("the key set carries the private half")
	}
}

// The one setting: provider (or nothing), or self; anything else, or
// either without what it needs, is refused.
func TestWhoVouchesIsOneSetting(t *testing.T) {
	k, _ := NewKey()
	good := VoucherConfig{Provider: "https://id.example.com", ClientID: "shop", Self: "https://shop.example.com", Key: k}
	if v, _ := NewVoucher("", good); v.(*ProviderVoucher).Endpoint != "https://id.example.com"+WorkloadPath {
		t.Error("the provider's endpoint")
	}
	if v, _ := NewVoucher("self", good); v.(*SelfVoucher).Subject != "site:shop" {
		t.Error("the self voucher's subject")
	}
	for who, c := range map[string]VoucherConfig{
		"someone":  good,
		"":         {ClientID: "shop", Key: k},
		"self":     {Self: "http://shop.example.com", ClientID: "shop", Key: k},
		"provider": {Provider: "https://id.example.com", ClientID: "shop"},
	} {
		if _, err := NewVoucher(who, c); err == nil {
			t.Errorf("%q %+v taken", who, c)
		}
	}
}

// The provider is asked as a server: a form with the assertion, nothing
// else.
func TestTheProviderIsAskedWithAnAssertion(t *testing.T) {
	s := newStand()
	var form url.Values
	inner := s.w["id.example.com"]
	s.w["id.example.com"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			form, _ = url.ParseQuery(string(body))
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			if r.Header.Get("Origin") != "" || r.Header.Get("Authorization") != "" {
				t.Errorf("headers: %v", r.Header)
			}
		}
		inner.ServeHTTP(w, r)
	})
	if _, err := s.voucher(t, "").Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if form.Get("client_assertion_type") != assertionType || len(form) != 2 {
		t.Errorf("the form: %v", form)
	}
}

package multipass

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"
)

// A call from the provider: a short token its key signed for
// this site alone, for one use, with no nonce, taken once.
func TestACallIsForThisSiteAloneAndTakenOnce(t *testing.T) {
	o := newOP(t)
	c, err := New(Config{Issuer: o.srv.URL, ClientID: "shop", RedirectURL: "https://shop.example.com/auth/callback",
		Secret: []byte("the-shops-own-test-secret-0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	n := 0
	call := func(bend func(map[string]any)) string {
		n++
		now := time.Now()
		cl := map[string]any{"iss": o.srv.URL, "aud": "shop", "sub": "user-2b81e4", "use": "people",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": random(8) + string(rune('a'+n%26))}
		if bend != nil {
			bend(cl)
		}
		return o.sign(cl)
	}

	tok := call(nil)
	if sub, err := c.VerifyCall(ctx, tok, "people"); err != nil || sub != "user-2b81e4" {
		t.Fatalf("a good call: %q %v", sub, err)
	}
	if _, err := c.VerifyCall(ctx, tok, "people"); err == nil {
		t.Error("the same call taken twice")
	}
	for name, bend := range map[string]func(map[string]any){
		"another site":   func(cl map[string]any) { cl["aud"] = "other-site" },
		"two audiences":  func(cl map[string]any) { cl["aud"] = []string{"shop", "other-site"} },
		"another issuer": func(cl map[string]any) { cl["iss"] = "https://evil.example" },
		"another use":    func(cl map[string]any) { cl["use"] = "orders" },
		"no use":         func(cl map[string]any) { delete(cl, "use") },
		"an ID token":    func(cl map[string]any) { cl["nonce"] = "n" },
		"expired":        func(cl map[string]any) { cl["exp"] = time.Now().Add(-time.Hour).Unix() },
		"an hour long":   func(cl map[string]any) { cl["exp"] = time.Now().Add(time.Hour).Unix() },
		"no subject":     func(cl map[string]any) { delete(cl, "sub") },
		"no jti":         func(cl map[string]any) { delete(cl, "jti") },
	} {
		if _, err := c.VerifyCall(ctx, call(bend), "people"); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// signed by another key under the same kid
	_, o.forge, _ = ed25519.GenerateKey(rand.Reader)
	if _, err := c.VerifyCall(ctx, call(nil), "people"); err == nil {
		t.Error("a forged call taken")
	}
	o.forge = nil
	if _, err := c.VerifyCall(ctx, "a.b.c", "people"); err == nil {
		t.Error("nonsense taken")
	}
	if _, err := c.VerifyCall(ctx, call(nil), ""); err == nil {
		t.Error("a call for no use taken")
	}
}

// Asker is VerifyCall over the request's bearer token: no bearer, no
// caller; a good one answers its sub.
func TestAskerReadsTheBearerToken(t *testing.T) {
	o := newOP(t)
	c, err := New(Config{Issuer: o.srv.URL, ClientID: "shop", RedirectURL: "https://shop.example.com/auth/callback",
		Secret: []byte("the-shops-own-test-secret-0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok := o.sign(map[string]any{"iss": o.srv.URL, "aud": "shop", "sub": "user-2b81e4", "use": "people",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": random(8)})
	ask := c.Asker("people")
	for name, h := range map[string]string{"none": "", "basic": "Basic " + tok, "bare": tok} {
		r := httptest.NewRequest("GET", "/people", nil)
		if h != "" {
			r.Header.Set("Authorization", h)
		}
		if _, err := ask(r); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	r := httptest.NewRequest("GET", "/people", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	if sub, err := ask(r); err != nil || sub != "user-2b81e4" {
		t.Fatalf("a good bearer: %q %v", sub, err)
	}
	if _, err := c.Asker("orders")(r); err == nil {
		t.Error("a token for people taken for orders")
	}
}

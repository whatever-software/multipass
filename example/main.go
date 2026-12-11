// A site that signs people in through an OpenID provider with multipass: a
// public page, and an orders page for its admins.
//
//	ISSUER=https://id.example.com CLIENT_ID=shop \
//	SITE_SECRET=$(openssl rand -hex 32) go run ./example
//
// then open http://localhost:8080/orders. Register the site with the
// provider first, with the redirect URI SITE_URL + "/auth/callback"
// (http://localhost:8080/auth/callback by default). The provider has to
// sign its ID tokens with EdDSA (Ed25519) and put the person's role on the
// site in a "role" claim.
//
// Settings: ISSUER (needed), CLIENT_ID (needed), SITE_SECRET (needed, 32
// bytes or more), SITE_URL (http://localhost:8080), PORT (8080).
package main

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/whatever-software/multipass"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	site := strings.TrimRight(env("SITE_URL", "http://localhost:8080"), "/")
	issuer := os.Getenv("ISSUER")
	auth, err := multipass.New(multipass.Config{
		Issuer:      issuer,
		ClientID:    os.Getenv("CLIENT_ID"),
		RedirectURL: site + "/auth/callback",
		Secret:      []byte(os.Getenv("SITE_SECRET")),
		Insecure:    strings.HasPrefix(site, "http://"),
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	auth.Mount(mux, "/auth") // GET /auth/login, GET /auth/callback, POST /auth/logout

	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html><meta name="viewport" content="width=device-width"><title>Example</title><main style="font:18px system-ui;max-width:30em;margin:2em auto">%s</main>`, body)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if p, ok := auth.Person(r); ok {
			page(w, fmt.Sprintf(`<p>Signed in as %s (%s).</p><p><a href="/orders">Orders</a></p><form method="post" action="/auth/logout"><button>Sign out</button></form>`,
				html.EscapeString(p.Username), html.EscapeString(p.Role)))
			return
		}
		page(w, `<p>The shop.</p><p><a href="/auth/login?next=/orders">Sign in</a></p>`)
	})
	mux.Handle("GET /orders", auth.Require("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := multipass.From(r.Context())
		page(w, fmt.Sprintf(`<h1>Orders</h1><p>For %s, whose role here is %s.</p><p><a href="/">Back</a></p>`,
			html.EscapeString(p.Name), html.EscapeString(p.Role)))
	})))
	addr := ":" + env("PORT", "8080")
	log.Printf("example site on %s, signing in through %s", site, issuer)
	log.Fatal(http.ListenAndServe(addr, mux))
}

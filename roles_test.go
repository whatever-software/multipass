package multipass

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// A site that keeps its own people: the provider says who, with no
// role; the site's own roles are read at every request, so a role given or
// taken off counts at once, and someone with none is signed in with none.
func TestASiteThatKeepsItsOwnPeopleReadsItsOwnRoles(t *testing.T) {
	o := newOP(t)
	o.role = "" // the provider says nothing of a role
	var mu sync.Mutex
	roles := map[string]string{}
	var seen []Person
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := New(Config{Issuer: o.srv.URL, ClientID: "shop", RedirectURL: srv.URL + "/auth/callback",
		Secret: []byte("the-shops-own-test-secret-0123456789abcdef"), Insecure: true,
		RoleOf:   func(id string) string { mu.Lock(); defer mu.Unlock(); return roles[id] },
		SignedIn: func(p Person) { seen = append(seen, p) }})
	if err != nil {
		t.Fatal(err)
	}
	c.Mount(mux, "/auth")
	mux.Handle("/orders", c.Require("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := From(r.Context())
		fmt.Fprintf(w, "orders for %s (%s)", p.Username, p.Role)
	})))
	mux.Handle("/mine", c.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "mine") })))
	mux.HandleFunc("/who", func(w http.ResponseWriter, r *http.Request) {
		p, ok := c.Person(r)
		fmt.Fprintf(w, "%v %s %q", ok, p.ID, p.Role)
	})

	b := browser()
	// no role here: signed in all the same, refused the admin's page
	if code, _, _ := get(t, b, srv.URL+"/orders"); code != http.StatusForbidden {
		t.Fatalf("no role: %d", code)
	}
	if _, body, _ := get(t, b, srv.URL+"/who"); body != `true user-7f3a9c ""` {
		t.Errorf("signed in with no role: %s", body)
	}
	if code, _, _ := get(t, b, srv.URL+"/mine"); code != http.StatusForbidden {
		t.Errorf("Require() with no role here: %d", code)
	}
	if len(seen) != 1 || seen[0].Name != "Ada" || seen[0].Username != "ada" {
		t.Errorf("the sign-in heard: %+v", seen)
	}
	// given the role on the site: at once, no sign-in again
	mu.Lock()
	roles["user-7f3a9c"] = "admin"
	mu.Unlock()
	if code, body, _ := get(t, b, srv.URL+"/orders"); code != 200 || body != "orders for ada (admin)" {
		t.Errorf("given admin: %d %q", code, body)
	}
	mu.Lock()
	delete(roles, "user-7f3a9c")
	mu.Unlock()
	if code, _, _ := get(t, b, srv.URL+"/orders"); code != http.StatusForbidden {
		t.Errorf("taken off: %d", code)
	}
	// SessionCookie is the same session Callback sets
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c.SessionCookie(Person{ID: "x"}))
	if p, ok := c.Person(r); !ok || p.ID != "x" {
		t.Errorf("SessionCookie: %v %+v", ok, p)
	}
	// a site that reads the token's role still wants one
	o2 := newOP(t)
	o2.role = ""
	s := newSite(t, o2)
	if code, _, _ := get(t, browser(), s.srv.URL+"/mine"); code != http.StatusUnauthorized {
		t.Errorf("no role in the token, no RoleOf: %d", code)
	}
}

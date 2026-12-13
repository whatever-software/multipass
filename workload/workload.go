// Package workload lets a Go site call the Claude API with no API key saved
// anywhere, through Anthropic's Workload Identity Federation: a short-lived
// JWT that names the site is traded at Anthropic's token endpoint for an
// access token, which is kept, renewed before it runs out, and sent as a
// Bearer. The standard library alone, no dependencies.
//
// Who signs that JWT (who vouches for the site) is one setting:
//
//   - the provider (the default): the OpenID provider the site already signs
//     people in through, which answers a client assertion signed by the
//     site's own key with a workload token naming the site (ProviderVoucher);
//   - the site itself ("self"): it signs the workload token with the same
//     key and publishes the key, so it is an issuer of its own
//     (SelfVoucher) — for the day it no longer has the provider.
//
// Either way the site keeps one ES256 key (Key) in its own storage and
// serves its public half (Key.JWKS). The key never leaves the site, and no
// secret is shared with anyone.
//
//	key, _ := workload.ParseKey(kept) // or workload.NewKey(), then keep key.Marshal()
//	v, _ := workload.NewVoucher(os.Getenv("WORKLOAD_VOUCHER"), workload.VoucherConfig{
//		Provider: "https://id.example.com", ClientID: "shop",
//		Self:     "https://shop.example.com", Key: key,
//	})
//	c := workload.New(workload.Config{Voucher: v, Rule: "fdrl_…", Organization: "…"})
//	answer, err := c.Messages(ctx, body)
package workload

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// API is Anthropic's API, the one address the Client asks.
	API = "https://api.anthropic.com"
	// Audience is the aud of a workload token a SelfVoucher signs: a
	// federation rule's audience match is set to it.
	Audience = API
	// Version is the anthropic-version a Messages request carries.
	Version = "2023-06-01"
	// WorkloadPath is where a ProviderVoucher asks the provider, under its
	// issuer, unless Endpoint says otherwise.
	WorkloadPath = "/oauth2/workload"

	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	jwtBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionLife = 2 * time.Minute
	selfLife      = 30 * time.Minute
	renewAhead    = 2 * time.Minute
	mustRenew     = 30 * time.Second
	most          = 4 << 20
)

// ── the key ──

// Key is a site's ES256 key (ECDSA over P-256), with its id.
type Key struct {
	kid  string
	priv *ecdsa.PrivateKey
}

// NewKey makes a key. Keep Marshal's bytes in the site's own storage, as a
// secret: they are the private half.
func NewKey() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{kid: kidOf(&priv.PublicKey), priv: priv}, nil
}

func kidOf(pub *ecdsa.PublicKey) string {
	raw, _ := pub.Bytes()
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

type keptKey struct {
	Kid string `json:"kid"`
	D   string `json:"d"`
}

// Marshal is the key as kept: its id and private scalar, JSON.
func (k *Key) Marshal() []byte {
	d, _ := k.priv.Bytes()
	raw, _ := json.Marshal(keptKey{Kid: k.kid, D: base64.RawURLEncoding.EncodeToString(d)})
	return raw
}

// ParseKey reads a key Marshal made.
func ParseKey(raw []byte) (*Key, error) {
	var kk keptKey
	if err := json.Unmarshal(raw, &kk); err != nil {
		return nil, errors.New("workload: not a kept key")
	}
	d, err := base64.RawURLEncoding.DecodeString(kk.D)
	if err != nil {
		return nil, errors.New("workload: not a kept key")
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, errors.New("workload: not a P-256 key")
	}
	if kk.Kid != kidOf(&priv.PublicKey) {
		return nil, errors.New("workload: the key's id does not match it")
	}
	return &Key{kid: kk.Kid, priv: priv}, nil
}

// ID is the key's id, its kid.
func (k *Key) ID() string { return k.kid }

// JWKS is the key's public half as a JSON Web Key Set, to serve at the
// address registered with the provider (its jwks_uri) and, for a site that
// vouches for itself, the one its discovery document names.
func (k *Key) JWKS() []byte {
	raw, _ := k.priv.PublicKey.Bytes()
	b := base64.RawURLEncoding.EncodeToString
	set, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "x": b(raw[1:33]), "y": b(raw[33:65]), "kid": k.kid, "alg": "ES256", "use": "sig",
	}}})
	return set
}

// Mount serves the key set at /.well-known/jwks.json and, with issuer set
// (a site that vouches for itself), a discovery document at
// /.well-known/openid-configuration naming issuer and the key set, so
// Anthropic can find the key by discovery.
func (k *Key) Mount(mux *http.ServeMux, issuer string) {
	public := func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Write(body)
	}
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) { public(w, k.JWKS()) })
	if issuer == "" {
		return
	}
	issuer = strings.TrimRight(issuer, "/")
	doc, _ := json.Marshal(map[string]any{
		"issuer": issuer, "jwks_uri": issuer + "/.well-known/jwks.json",
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) { public(w, doc) })
}

// sign is a compact JWS of claims, ES256 by k (R||S, RFC 7518 3.4).
func (k *Key) sign(claims map[string]any) (string, error) {
	b := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": k.kid})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := b(head) + "." + b(body)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b(sig), nil
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ── who vouches ──

// Voucher hands out a fresh workload token for each exchange: Anthropic
// takes each one once (its jti).
type Voucher interface {
	Token(ctx context.Context) (string, error)
}

// ProviderVoucher asks the provider: a client assertion (RFC 7523 section
// 2.2) signed by Key, with iss and sub ClientID and aud the endpoint,
// posted as a form; the answer's workload_token is the token. The provider
// knows the site by ClientID and finds Key at the jwks_uri it registered.
type ProviderVoucher struct {
	Endpoint string // https://id.example.com/oauth2/workload
	ClientID string
	Key      *Key
	HTTP     *http.Client
	Now      func() time.Time
}

// Token asks the provider for one workload token.
func (v *ProviderVoucher) Token(ctx context.Context) (string, error) {
	now := clock(v.Now)
	a, err := v.Key.sign(map[string]any{
		"iss": v.ClientID, "sub": v.ClientID, "aud": v.Endpoint,
		"iat": now.Unix(), "exp": now.Add(assertionLife).Unix(), "jti": randomID(),
	})
	if err != nil {
		return "", err
	}
	form := url.Values{"client_assertion_type": {assertionType}, "client_assertion": {a}}
	req, err := http.NewRequestWithContext(ctx, "POST", v.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := noRedirects(v.HTTP).Do(req)
	if err != nil {
		return "", errors.New("workload: the provider was not reached")
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("workload: the provider answered %d", res.StatusCode)
	}
	var out struct {
		WorkloadToken string `json:"workload_token"`
	}
	if json.Unmarshal(raw, &out) != nil || strings.Count(out.WorkloadToken, ".") != 2 {
		return "", errors.New("workload: the provider's answer has no workload token")
	}
	return out.WorkloadToken, nil
}

// SelfVoucher signs the workload token itself: iss Issuer (the site's
// origin, serving Key.Mount's documents), sub Subject, aud Audience,
// thirty minutes, a jti of its own.
type SelfVoucher struct {
	Issuer  string // https://shop.example.com
	Subject string // what a federation rule matches, e.g. site:shop
	Key     *Key
	Now     func() time.Time
}

// Token signs one workload token.
func (v *SelfVoucher) Token(context.Context) (string, error) {
	now := clock(v.Now)
	return v.Key.sign(map[string]any{
		"iss": strings.TrimRight(v.Issuer, "/"), "sub": v.Subject, "aud": Audience,
		"iat": now.Unix(), "exp": now.Add(selfLife).Unix(), "jti": randomID(),
	})
}

// VoucherConfig is what NewVoucher needs for either voucher.
type VoucherConfig struct {
	// Provider is the provider's issuer, the one the site signs in
	// through; Endpoint, if set, is its workload address instead of
	// Provider + WorkloadPath. ClientID is the site's client id there.
	Provider, Endpoint, ClientID string
	// Self is the site's own origin, its issuer when it vouches for
	// itself; Subject is the sub it signs (default "site:" + ClientID).
	Self, Subject string
	// Key is the site's key, for either.
	Key  *Key
	HTTP *http.Client
	Now  func() time.Time
}

// NewVoucher is the voucher a setting names: "" or "provider" (the
// default) asks the provider; "self" signs with the site's own key.
func NewVoucher(who string, c VoucherConfig) (Voucher, error) {
	if c.Key == nil {
		return nil, errors.New("workload: a voucher needs the site's key")
	}
	switch strings.TrimSpace(who) {
	case "", "provider":
		end := c.Endpoint
		if end == "" && c.Provider != "" {
			end = strings.TrimRight(c.Provider, "/") + WorkloadPath
		}
		if !strings.HasPrefix(end, "https://") || c.ClientID == "" {
			return nil, errors.New("workload: the provider voucher needs an https provider and a client id")
		}
		return &ProviderVoucher{Endpoint: end, ClientID: c.ClientID, Key: c.Key, HTTP: c.HTTP, Now: c.Now}, nil
	case "self":
		sub := c.Subject
		if sub == "" && c.ClientID != "" {
			sub = "site:" + c.ClientID
		}
		if !strings.HasPrefix(c.Self, "https://") || sub == "" {
			return nil, errors.New("workload: the self voucher needs the site's https origin and a subject")
		}
		return &SelfVoucher{Issuer: c.Self, Subject: sub, Key: c.Key, Now: c.Now}, nil
	}
	return nil, fmt.Errorf("workload: who vouches is \"provider\" or \"self\", not %q", who)
}

// ── the client ──

// Config is a Client's settings: the voucher and the federation rule's ids
// (plain ids, not secrets).
type Config struct {
	Voucher      Voucher
	Rule         string // fdrl_…
	Organization string // the organization's UUID
	Workspace    string // wrkspc_…, only when the rule spans several
	HTTP         *http.Client
	Now          func() time.Time
}

// Client trades workload tokens for access tokens and asks the API.
type Client struct {
	cfg     Config
	mu      sync.Mutex
	token   string
	expires time.Time
}

// New is a Client.
func New(c Config) *Client { return &Client{cfg: c} }

// AccessToken is an access token: the one kept while it has more than two
// minutes left, else a new one — or, if the exchange fails, the kept one
// while it has more than thirty seconds left.
func (c *Client) AccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := clock(c.cfg.Now)
	if c.token != "" && now.Before(c.expires.Add(-renewAhead)) {
		return c.token, nil
	}
	tok, life, err := c.exchange(ctx)
	if err != nil {
		if c.token != "" && now.Before(c.expires.Add(-mustRenew)) {
			return c.token, nil
		}
		return "", err
	}
	c.token, c.expires = tok, now.Add(life)
	return tok, nil
}

func (c *Client) exchange(ctx context.Context) (string, time.Duration, error) {
	if c.cfg.Voucher == nil || c.cfg.Rule == "" || c.cfg.Organization == "" {
		return "", 0, errors.New("workload: a voucher, a rule and an organization are needed")
	}
	assertion, err := c.cfg.Voucher.Token(ctx)
	if err != nil {
		return "", 0, err
	}
	in := map[string]string{"grant_type": jwtBearer, "assertion": assertion,
		"federation_rule_id": c.cfg.Rule, "organization_id": c.cfg.Organization}
	if c.cfg.Workspace != "" {
		in["workspace_id"] = c.cfg.Workspace
	}
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, "POST", API+"/v1/oauth/token", bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := noRedirects(c.cfg.HTTP).Do(req)
	if err != nil {
		return "", 0, errors.New("workload: the token exchange was not reached")
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("workload: the token exchange answered %d%s", res.StatusCode, requestID(res))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if json.Unmarshal(raw, &out) != nil || out.AccessToken == "" || !strings.EqualFold(out.TokenType, "Bearer") || out.ExpiresIn <= 0 {
		return "", 0, errors.New("workload: the token exchange's answer is not a Bearer token")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// Messages posts body (a Messages request, JSON) to the API with the
// access token and answers the reply on a 200. Another status is an error
// carrying the status and the request id, never the body or the token; a
// 401 drops the kept token, so the next call exchanges again.
func (c *Client) Messages(ctx context.Context, body []byte) ([]byte, error) {
	tok, err := c.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", API+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("anthropic-version", Version)
	res, err := noRedirects(c.cfg.HTTP).Do(req)
	if err != nil {
		return nil, errors.New("workload: the API was not reached")
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, most))
	if res.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		if c.token == tok {
			c.token, c.expires = "", time.Time{}
		}
		c.mu.Unlock()
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("workload: the API answered %d%s", res.StatusCode, requestID(res))
	}
	return raw, nil
}

func requestID(res *http.Response) string {
	if id := res.Header.Get("request-id"); id != "" {
		return " (request " + id + ")"
	}
	return ""
}

// noRedirects is base (or a plain client) answering a redirect as it is.
func noRedirects(base *http.Client) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: 60 * time.Second}
	}
	c := *base
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func clock(now func() time.Time) time.Time {
	if now == nil {
		return time.Now()
	}
	return now()
}

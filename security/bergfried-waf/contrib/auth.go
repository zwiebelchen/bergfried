package main

// Sign-in in front of a web site (zero trust access) with OpenID Connect: Microsoft Entra ID or any other
// provider. Authorization code flow with PKCE, only the standard library. Who is signed in is in an
// encrypted cookie of this one host, the server keeps nothing. Whether somebody may use the site is decided
// at the sign-in and becomes invalid with the list of the allowed: the cookie is bound to it.

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	loginPath     = "/.bergfried/"
	callbackPath  = loginPath + "callback"
	logoutPath    = loginPath + "logout"
	sessionCookie = "__Host-bergfried"
	stateCookie   = "__Host-bergfried-login"
	clockSkew     = 2 * time.Minute
	maxAnswer     = 1 << 20
)

// Login is who may use a site.
type Login struct {
	Users  []string `json:"users"`  // max@example.com, empty lists: everybody with an account at the provider
	Groups []string `json:"groups"` // object IDs, or names for providers that send names
	Exempt []string `json:"exempt"` // networks that need no sign-in
	Open   []string `json:"open"`   // beginnings of paths that need no sign-in
	Hours  int      `json:"hours"`

	networks []*net.IPNet
	mark     string
}

// Provider is the OpenID Connect provider.
type Provider struct {
	Issuer string `json:"issuer"`
	Client string `json:"client"`
	Secret string `json:"secret"`
	Key    string `json:"key"` // for the cookies, 32 bytes in base64
	Page   string `json:"page"`

	aead   cipher.AEAD
	client *http.Client
	mu     sync.Mutex
	meta   *metadata
	keys   map[string]crypto.PublicKey
	read   time.Time
}

type metadata struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Keys          string `json:"jwks_uri"`
}

type session struct {
	User string `json:"u"`
	Host string `json:"h"`
	Mark string `json:"m"`
	End  int64  `json:"e"`
}

type pendingLogin struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Host     string `json:"h"`
	Target   string `json:"t"`
	End      int64  `json:"e"`
}

func (l *Login) prepare() error {
	for _, x := range l.Exempt {
		if !strings.Contains(x, "/") {
			if strings.Contains(x, ":") {
				x += "/128"
			} else {
				x += "/32"
			}
		}
		_, n, err := net.ParseCIDR(x)
		if err != nil {
			return err
		}
		l.networks = append(l.networks, n)
	}
	for _, x := range l.Open {
		if !strings.HasPrefix(x, "/") || x == "/" {
			return fmt.Errorf("%q is no path that can be open", x)
		}
	}
	if l.Hours < 1 {
		l.Hours = 8
	}
	for i := range l.Users {
		l.Users[i] = strings.ToLower(l.Users[i])
	}
	for i := range l.Groups {
		l.Groups[i] = strings.ToLower(l.Groups[i])
	}
	sum := sha256.Sum256([]byte(strings.Join(l.Users, "\n") + "\x00" + strings.Join(l.Groups, "\n")))
	l.mark = base64.RawURLEncoding.EncodeToString(sum[:9])
	return nil
}

func (p *Provider) prepare() error {
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" {
		return fmt.Errorf("%q is not the address of a provider", p.Issuer)
	}
	if p.Client == "" || p.Secret == "" {
		return errors.New("sign-in: application ID or secret is missing")
	}
	key, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil || len(key) != 32 {
		return errors.New("sign-in: no key for the cookies")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	p.aead, err = cipher.NewGCM(block)
	p.client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return err
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// seal: the name of the cookie is authenticated, one kind can not be used as the other.
func (p *Provider) seal(kind string, value any) string {
	data, _ := json.Marshal(value)
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(p.aead.Seal(nonce, nonce, data, []byte(kind)))
}

func (p *Provider) unseal(kind string, r *http.Request, value any) bool {
	c, err := r.Cookie(kind)
	if err != nil {
		return false
	}
	data, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(data) < p.aead.NonceSize() {
		return false
	}
	n := p.aead.NonceSize()
	plain, err := p.aead.Open(nil, data[:n], data[n:], []byte(kind))
	return err == nil && json.Unmarshal(plain, value) == nil
}

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (p *Provider) fetch(ctx context.Context, r *http.Request, value any) error {
	answer, err := p.client.Do(r.WithContext(ctx))
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswer))
	if err != nil {
		return err
	}
	if answer.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
			Text  string `json:"error_description"`
		}
		_ = json.Unmarshal(data, &e)
		first, _, _ := strings.Cut(e.Text, "\n")
		return fmt.Errorf("%s answers %d %s %s", r.URL.Hostname(), answer.StatusCode, clean(e.Error, 60), clean(first, 200))
	}
	return json.Unmarshal(data, value)
}

// discover reads the addresses and keys of the provider, again after a day or for an unknown key.
func (p *Provider) discover(ctx context.Context, wanted string) (*metadata, crypto.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	age := time.Since(p.read)
	if p.meta == nil || age > 24*time.Hour || wanted != "" && p.keys[wanted] == nil && age > time.Minute {
		meta := &metadata{}
		r, err := http.NewRequest("GET", strings.TrimSuffix(p.Issuer, "/")+"/.well-known/openid-configuration", nil)
		if err != nil {
			return nil, nil, err
		}
		if err := p.fetch(ctx, r, meta); err != nil {
			return nil, nil, err
		}
		// Microsoft names the tenant by its number when it was asked with a domain
		own, _ := url.Parse(p.Issuer)
		found, err := url.Parse(meta.Issuer)
		if err != nil || strings.TrimSuffix(meta.Issuer, "/") != strings.TrimSuffix(p.Issuer, "/") &&
			!(own.Hostname() == "login.microsoftonline.com" && found.Hostname() == own.Hostname() && !strings.ContainsAny(meta.Issuer, "{}")) {
			return nil, nil, fmt.Errorf("the provider calls itself %q", clean(meta.Issuer, 100))
		}
		for _, x := range []string{meta.Authorization, meta.Token, meta.Keys} {
			if !strings.HasPrefix(x, "https://") {
				return nil, nil, errors.New("the provider does not use HTTPS")
			}
		}
		var set struct {
			Keys []struct{ Kty, Kid, Use, N, E, Crv, X, Y string }
		}
		if r, err = http.NewRequest("GET", meta.Keys, nil); err != nil {
			return nil, nil, err
		}
		if err := p.fetch(ctx, r, &set); err != nil {
			return nil, nil, err
		}
		number := func(s string) *big.Int {
			b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
			return new(big.Int).SetBytes(b)
		}
		keys := map[string]crypto.PublicKey{}
		for _, k := range set.Keys {
			switch {
			case k.Use != "" && k.Use != "sig":
			case k.Kty == "RSA":
				if n, e := number(k.N), number(k.E); n.BitLen() >= 2048 && e.IsInt64() && e.Int64() > 2 && e.Int64() < 1<<31 {
					keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
				}
			case k.Kty == "EC" && k.Crv == "P-256":
				if x, y := number(k.X), number(k.Y); elliptic.P256().IsOnCurve(x, y) {
					keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
				}
			}
		}
		p.meta, p.keys, p.read = meta, keys, time.Now()
	}
	return p.meta, p.keys[wanted], nil
}

type claims struct {
	Issuer    string          `json:"iss"`
	Audience  json.RawMessage `json:"aud"`
	Expires   float64         `json:"exp"`
	NotBefore float64         `json:"nbf"`
	Nonce     string          `json:"nonce"`
	Subject   string          `json:"sub"`
	Name      string          `json:"preferred_username"`
	Email     string          `json:"email"`
	Verified  any             `json:"email_verified"`
	Groups    []string        `json:"groups"`
	Overflow  map[string]any  `json:"_claim_names"`
}

// verify checks the signature and everything in the token that has to be ours.
func (p *Provider) verify(ctx context.Context, token, nonce string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("no token")
	}
	var header struct{ Alg, Kid string }
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(raw, &header) != nil {
		return nil, errors.New("broken token")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("broken token")
	}
	meta, key, err := p.discover(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	good := false
	switch k := key.(type) {
	case *rsa.PublicKey:
		good = header.Alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], signature) == nil
	case *ecdsa.PublicKey:
		good = header.Alg == "ES256" && len(signature) == 64 &&
			ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	}
	if !good {
		return nil, errors.New("the signature of the token is wrong")
	}
	c := &claims{}
	if raw, err = base64.RawURLEncoding.DecodeString(parts[1]); err != nil || json.Unmarshal(raw, c) != nil {
		return nil, errors.New("broken token")
	}
	var one string
	var many []string
	if json.Unmarshal(c.Audience, &one) == nil {
		many = []string{one}
	} else if json.Unmarshal(c.Audience, &many) != nil || len(many) != 1 {
		// several audiences would need a look at who the token was made for
		return nil, errors.New("the token is not only for us")
	}
	now := float64(time.Now().Unix())
	switch {
	case c.Issuer != meta.Issuer:
		return nil, errors.New("the token comes from somebody else")
	case many[0] != p.Client:
		return nil, errors.New("the token is for another application")
	case c.Nonce == "" || c.Nonce != nonce:
		return nil, errors.New("the token belongs to another sign-in")
	case c.Expires < now-clockSkew.Seconds() || c.NotBefore > now+clockSkew.Seconds():
		return nil, errors.New("the token is not valid now, is the clock right?")
	}
	return c, nil
}

func (c *claims) user() string {
	name := c.Name
	if name == "" && (c.Verified == true || c.Verified == "true") {
		name = c.Email
	}
	if name == "" {
		name = c.Subject
	}
	return strings.ToLower(clean(name, 200))
}

func (l *Login) allows(c *claims) (bool, string) {
	if len(l.Users)+len(l.Groups) == 0 {
		return true, ""
	}
	user := c.user()
	for _, x := range l.Users {
		if x == user {
			return true, ""
		}
	}
	for _, x := range l.Groups {
		for _, g := range c.Groups {
			if strings.EqualFold(x, g) {
				return true, ""
			}
		}
	}
	if len(l.Groups) > 0 && c.Overflow["groups"] != nil {
		return false, "too many groups for a token, let the provider only send the groups assigned to the application"
	}
	if len(l.Groups) > 0 && len(c.Groups) == 0 {
		return false, "the provider sends no groups"
	}
	return false, "not in the list of the allowed"
}

// free: no sign-in needed. A path only counts when no server can read it differently.
func (l *Login) free(r *http.Request, client string) bool {
	if ip := net.ParseIP(client); ip != nil {
		for _, n := range l.networks {
			if n.Contains(ip) {
				return true
			}
		}
	}
	raw := r.URL.EscapedPath()
	if strings.ContainsAny(raw, `\;`) || strings.Contains(strings.ToLower(raw), "%2f") || strings.Contains(strings.ToLower(raw), "%5c") || strings.Contains(strings.ToLower(raw), "%25") ||
		strings.Contains(r.URL.Path, "//") || strings.TrimSuffix(path.Clean(r.URL.Path), "/") != strings.TrimSuffix(r.URL.Path, "/") {
		return false
	}
	for _, x := range l.Open {
		if r.URL.Path == strings.TrimSuffix(x, "/") || strings.HasPrefix(r.URL.Path, strings.TrimSuffix(x, "/")+"/") {
			return true
		}
	}
	return false
}

// hidden: our cookies and names of users that a client could claim, the server behind must not see them.
func hidden(r *http.Request) {
	for name := range r.Header {
		switch strings.ReplaceAll(strings.ToLower(name), "_", "-") {
		case "remote-user", "x-remote-user", "x-forwarded-user", "x-forwarded-email", "x-forwarded-groups", "x-forwarded-preferred-username",
			"x-auth-request-user", "x-auth-request-email", "x-webauth-user", "x-authentik-username":
			delete(r.Header, name)
		}
	}
	var keep []string
	for _, line := range r.Header.Values("Cookie") {
		for _, x := range strings.Split(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(x), "=")
			if name != "" && name != sessionCookie && !strings.HasPrefix(name, stateCookie) {
				keep = append(keep, strings.TrimSpace(x))
			}
		}
	}
	// a client must not have the name of the user removed on the way
	if strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		r.Header.Set("Connection", "Upgrade")
	} else {
		r.Header.Del("Connection")
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// signedIn returns the user, or answers the request itself and returns false.
func (s *Server) signedIn(w http.ResponseWriter, r *http.Request, site *Site, client, host string) (string, bool) {
	p, l := s.cfg.Provider, site.Login
	w.Header().Set("Cache-Control", "no-store")
	if p == nil {
		// never open a site because the sign-in is not set up
		page(w, http.StatusServiceUnavailable, "The sign-in for this site is not set up yet.")
		return "", false
	}
	switch {
	case r.URL.Path == callbackPath:
		s.callback(w, r, site, client, host)
		return "", false
	case r.URL.Path == logoutPath:
		setCookie(w, sessionCookie, "", -1)
		page(w, http.StatusOK, "You are signed out here. You are still signed in at the provider.")
		return "", false
	}
	var have session
	if p.unseal(sessionCookie, r, &have) && have.Host == host && have.Mark == l.mark && have.End > time.Now().Unix() {
		w.Header().Del("Cache-Control")
		return have.User, true
	}
	if l.free(r, client) {
		w.Header().Del("Cache-Control")
		return "", true
	}
	if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Upgrade") != "" {
		page(w, http.StatusUnauthorized, "Please sign in: open this site in the browser.")
		return "", false
	}
	meta, _, err := p.discover(r.Context(), "")
	if err != nil {
		log.Printf("sign-in: %v", err)
		page(w, http.StatusBadGateway, "The sign-in does not work at the moment, the provider can not be reached.")
		return "", false
	}
	login := pendingLogin{random(), random(), random(), host, r.URL.RequestURI(), time.Now().Add(10 * time.Minute).Unix()}
	if len(login.Target) > 1500 {
		login.Target = "/"
	}
	// one per sign-in: a browser that opens several tabs at once has several
	setCookie(w, stateCookie+login.State[:8], p.seal(stateCookie+login.State[:8], login), 600)
	challenge := sha256.Sum256([]byte(login.Verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {p.Client}, "redirect_uri": {"https://" + host + callbackPath}, "scope": {"openid profile email"},
		"state": {login.State}, "nonce": {login.Nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	sep := "?"
	if strings.Contains(meta.Authorization, "?") {
		sep = "&"
	}
	w.Header().Set("Location", meta.Authorization+sep+q.Encode())
	w.WriteHeader(http.StatusFound)
	return "", false
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request, site *Site, client, host string) {
	p := s.cfg.Provider
	var login pendingLogin
	q := r.URL.Query()
	name := stateCookie
	if x := q.Get("state"); len(x) == 43 && !strings.ContainsAny(x[:8], "=;, ") {
		name += x[:8]
	}
	found := p.unseal(name, r, &login)
	if found {
		setCookie(w, name, "", -1)
	}
	if !found || login.Host != host || login.End < time.Now().Unix() || q.Get("state") != login.State {
		page(w, http.StatusBadRequest, "This sign-in has expired. Please open the site again.")
		return
	}
	fail := func(user, reason string) {
		log.Printf("sign-in at %s: %s %s", site.Name, user, reason)
		s.write(s.events, event{Time: now(), Site: site.Name, Src: client, Host: host, Method: "GET", Path: callbackPath, Action: "block", User: user,
			Rules: []Rule{{0, "sign-in refused: " + reason}}})
	}
	if q.Get("code") == "" {
		fail("", clean(q.Get("error")+" "+q.Get("error_description"), 200))
		page(w, http.StatusForbidden, "The provider has refused the sign-in.")
		return
	}
	c, err := p.exchange(r.Context(), q.Get("code"), login, host)
	if err != nil {
		fail("", err.Error())
		page(w, http.StatusBadGateway, "The sign-in did not work. Details are in the log of the firewall.")
		return
	}
	user := c.user()
	if ok, reason := site.Login.allows(c); !ok {
		fail(user, reason)
		page(w, http.StatusForbidden, "You are signed in as "+user+", but this account may not use this site.")
		return
	}
	s.write(s.events, event{Time: now(), Site: site.Name, Src: client, Host: host, Method: "GET", Path: callbackPath, Action: "pass", User: user, Rules: []Rule{{0, "signed in"}}})
	end := time.Now().Add(time.Duration(site.Login.Hours) * time.Hour)
	setCookie(w, sessionCookie, p.seal(sessionCookie, session{user, host, site.Login.mark, end.Unix()}), site.Login.Hours*3600)
	target := login.Target
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, `/\`) || strings.HasPrefix(target, loginPath) {
		target = "/"
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func (p *Provider) exchange(ctx context.Context, code string, login pendingLogin, host string) (*claims, error) {
	meta, _, err := p.discover(ctx, "")
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://" + host + callbackPath}, "client_id": {p.Client},
		"client_secret": {p.Secret}, "code_verifier": {login.Verifier}}
	r, err := http.NewRequest("POST", meta.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	var answer struct {
		Token string `json:"id_token"`
	}
	if err := p.fetch(ctx, r, &answer); err != nil {
		return nil, err
	}
	return p.verify(ctx, answer.Token, login.Nonce)
}

// logonPage: who opens it and signs in is known to the policies for users and groups at this address.
func (s *Server) logonPage(w http.ResponseWriter, user, client string) {
	text := "The firewall knows you at this address within a minute."
	// an address in the internet belongs to everybody behind it
	if ip := net.ParseIP(client); ip != nil && ip.IsPrivate() {
		s.write(s.logons, map[string]any{"time": now(), "user": user, "ip": client})
	} else {
		text = "This is not an address of the internal network, nothing changes for it."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Signed in</title></head><body><h1>Signed in</h1><p>%s, %s</p>"+
		"<p>%s</p><p><a href=\"%s\">Sign out here</a></p></body></html>\n",
		html.EscapeString(user), html.EscapeString(client), text, logoutPath)
}

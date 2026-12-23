// bergfried-wafd: web application firewall in front of own web servers.
//
// Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//
// pf redirects HTTPS (and HTTP) of the public addresses to this service. It
// decrypts with the certificates of OPNsense, has every request checked by
// Coraza (Apache-2.0, unmodified) with the OWASP Core Rule Set and hands what
// may pass to the web server or reverse proxy behind it, with the name the
// client asked for. Settings and keys are read once as root, then the process
// becomes an ordinary user: new settings mean a restart.
//
//	bergfried-wafd -c <config>         run
//	bergfried-wafd -c <config> -check  load everything, say what is wrong, exit
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxEvents = 5 << 20
	acme      = "/.well-known/acme-challenge/"
	testHost  = "bergfried-check.invalid"
)

// Exception switches a rule off, everywhere or below a path.
type Exception struct {
	Rule int
	Path string
}

// Site is one entry of the page "Web application firewall".
type Site struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Hosts        []string `json:"hosts"`
	Backend      string   `json:"backend"`
	HTTPBackend  string   `json:"http_backend"`
	Verify       bool     `json:"verify"`
	Block        bool     `json:"block"`
	Paranoia     int      `json:"paranoia"`
	InspectBytes int64    `json:"inspect_bytes"`
	Answers      string   `json:"answers"` // "", "report" or "block"
	Exceptions   []string `json:"exceptions"`
	Login        *Login   `json:"login"`
	Device       *Device  `json:"device"`

	exceptions []Exception
	engine     Engine
	proxy      *httputil.ReverseProxy
	acmeProxy  *httputil.ReverseProxy
	page       bool
}

// Config is written by scripts/bergfried/waf.py.
type Config struct {
	HTTPS        []string `json:"https"`
	HTTP         []string `json:"http"`
	User         string   `json:"user"`
	Events       string   `json:"events"`
	Stats        string   `json:"stats"`
	Certificates []struct {
		Name string `json:"name"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	} `json:"certificates"`
	Sites    []*Site   `json:"sites"`
	Provider *Provider `json:"provider"`
	Logons   string    `json:"logons"`

	logon *Site
}

// Rule is a rule that matched.
type Rule struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
}

// Verdict of the engine about one request.
type Verdict struct {
	Hit     bool // an attack according to the rules, whether blocked or not
	Blocked bool
	Rules   []Rule
	done    func()
	// looks at the answer of the web server to this request, nil when that is switched off
	answer func(*http.Response) (Verdict, error)
}

// so much of an answer is looked at
const answerBytes = 512 << 10

type checkKey struct{}

var errAnswer = errors.New("the answer of the web server was stopped")

// Engine checks a request, the body can be read again afterwards.
type Engine interface {
	Check(r *http.Request, client string, port int) (Verdict, error)
}

type event struct {
	Time   float64 `json:"time"`
	Site   string  `json:"site"`
	Src    string  `json:"src"`
	Host   string  `json:"host"`
	Method string  `json:"method"`
	Path   string  `json:"path"`
	Action string  `json:"action"`
	Rules  []Rule  `json:"rules"`
	User   string  `json:"user,omitempty"`
}

type siteStats struct {
	Requests uint64 `json:"requests"`
	Attacks  uint64 `json:"attacks"`
	Blocked  uint64 `json:"blocked"`
	Errors   uint64 `json:"errors"`
	Answers  uint64 `json:"answers"`
}

// Server holds everything that is shared by the connections.
type Server struct {
	cfg     *Config
	started time.Time
	mu      sync.Mutex
	events  *os.File
	stats   *os.File
	logons  *os.File
	counts  map[string]*siteStats
}

var exceptionLine = regexp.MustCompile(`^(\d{6})(?: (/[A-Za-z0-9._~/%@:+-]*))?$`)
var hostLine = regexp.MustCompile(`^(\*|(\*\.)?[a-z0-9_]([a-z0-9_.-]*[a-z0-9])?)$`)

func load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.Provider != nil {
		if err := cfg.Provider.prepare(); err != nil {
			return nil, err
		}
	}
	for _, s := range cfg.Sites {
		if s.Login != nil {
			if err := s.Login.prepare(); err != nil {
				return nil, fmt.Errorf("%s: %w", s.Name, err)
			}
		}
		if s.Device != nil {
			if err := s.Device.prepare(); err != nil {
				return nil, fmt.Errorf("%s: %w", s.Name, err)
			}
		}
		if s.Paranoia < 1 || s.Paranoia > 4 {
			s.Paranoia = 1
		}
		if s.InspectBytes <= 0 {
			s.InspectBytes = 1 << 20
		}
		for i, h := range s.Hosts {
			s.Hosts[i] = strings.ToLower(h)
			if !hostLine.MatchString(s.Hosts[i]) {
				return nil, fmt.Errorf("%s: %q is not a host name", s.Name, h)
			}
		}
		for _, line := range s.Exceptions {
			m := exceptionLine.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("%s: %q is not an exception", s.Name, line)
			}
			id, _ := strconv.Atoi(m[1])
			s.exceptions = append(s.exceptions, Exception{id, m[2]})
		}
		if s.proxy, err = newProxy(s, s.Backend); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
		if s.HTTPBackend != "" {
			if s.acmeProxy, err = newProxy(s, s.HTTPBackend); err != nil {
				return nil, fmt.Errorf("%s: %w", s.Name, err)
			}
		}
		if s.engine, err = newEngine(s); err != nil {
			return nil, fmt.Errorf("%s: rules: %w", s.Name, err)
		}
	}
	if cfg.Provider != nil && cfg.Provider.Page != "" {
		// not among cfg.Sites: there is no server behind it and nothing to check
		site := &Site{ID: "logon", Name: "Logon page", Hosts: []string{strings.ToLower(cfg.Provider.Page)}, Login: &Login{Hours: 8}, page: true}
		if !hostLine.MatchString(site.Hosts[0]) || strings.Contains(site.Hosts[0], "*") {
			return nil, fmt.Errorf("%q is not a host name", cfg.Provider.Page)
		}
		_ = site.Login.prepare()
		cfg.logon = site
	}
	return cfg, nil
}

func certificates(cfg *Config) ([]tls.Certificate, error) {
	var result []tls.Certificate
	for _, c := range cfg.Certificates {
		pair, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
		if err != nil {
			return nil, fmt.Errorf("certificate %s: %w", c.Name, err)
		}
		result = append(result, pair)
	}
	if len(cfg.HTTPS) > 0 && len(result) == 0 {
		return nil, errors.New("no certificate")
	}
	return result, nil
}

func plainHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
}

// newProxy always connects to the backend, but asks for the name the client
// asked for: a reverse proxy behind us chooses its site and certificate by it.
func newProxy(s *Site, backend string) (*httputil.ReverseProxy, error) {
	u, err := url.Parse(backend)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not the address of a web server", backend)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	address := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = u.Scheme
			p.Out.URL.Host = plainHost(p.In.Host)
			p.Out.Host = p.In.Host
			client, _, _ := net.SplitHostPort(p.In.RemoteAddr)
			proto := "http"
			if p.In.TLS != nil {
				proto = "https"
			}
			// never what the client claims
			for _, name := range []string{"Forwarded", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-Url", "X-Rewrite-Url", "True-Client-Ip", "Cf-Connecting-Ip"} {
				p.Out.Header.Del(name)
			}
			p.Out.Header.Set("X-Forwarded-For", client)
			p.Out.Header.Set("X-Real-Ip", client)
			p.Out.Header.Set("X-Forwarded-Proto", proto)
			p.Out.Header.Set("X-Forwarded-Host", p.In.Host)
			if s.Answers != "" {
				// nobody can look into a packed page
				p.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(r *http.Response) error {
			// offers HTTP/3 past us
			r.Header.Del("Alt-Svc")
			if check, ok := r.Request.Context().Value(checkKey{}).(func(*http.Response) error); ok && r.StatusCode != http.StatusSwitchingProtocols && r.Request.Method != http.MethodHead {
				return check(r)
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", address)
			},
			// the way to the server is our own network, its certificate often none that can be verified
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: !s.Verify, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			MaxIdleConns:          200,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       60 * time.Second,
			ExpectContinueTimeout: time.Second,
			DisableCompression:    true,
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errAnswer) {
				page(w, http.StatusForbidden, "The firewall has stopped this answer of the web server because it reveals something that is not meant for you.")
				return
			}
			if !errors.Is(err, context.Canceled) {
				log.Printf("%s: %v", s.Name, err)
			}
			page(w, http.StatusBadGateway, "The web server does not answer.")
		},
	}, nil
}

func page(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintf(w, "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>%d %s</title></head><body><h1>%s</h1><p>%s</p></body></html>\n",
		code, http.StatusText(code), http.StatusText(code), text)
}

// siteFor: an exact name wins over a wildcard, the longer wildcard over the shorter.
func (s *Server) siteFor(host string) *Site {
	var best *Site
	length := -1
	for _, site := range s.cfg.Sites {
		for _, h := range site.Hosts {
			n := -1
			switch {
			case h == host:
				n = 1 << 20
			case h == "*":
				n = 0
			case strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]) && len(host) > len(h)-1:
				n = len(h)
			}
			if n > length {
				best, length = site, n
			}
		}
	}
	return best
}

// binary: files in which text rules only find accidents. Web applications do
// not take such a body for a form. Exactly one header, otherwise it is unclear
// which one the server behind believes.
func binary(contentType []string) bool {
	if len(contentType) != 1 {
		return false
	}
	kind, _, _ := strings.Cut(strings.ToLower(contentType[0]), ";")
	kind = strings.TrimSpace(kind)
	for _, x := range []string{"image/", "video/", "audio/", "font/"} {
		if strings.HasPrefix(kind, x) && kind != "image/svg+xml" {
			return true
		}
	}
	switch kind {
	case "application/octet-stream", "application/offset+octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-gzip",
		"application/x-tar", "application/x-7z-compressed", "application/java-archive",
		// line breaks are part of the format
		"text/calendar", "text/vcard",
		"application/x-git-upload-pack-request", "application/x-git-receive-pack-request":
		return true
	}
	return false
}

func (s *Server) count(site *Site, change func(*siteStats)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.counts[site.ID]
	if c == nil {
		c = &siteStats{}
		s.counts[site.ID] = c
	}
	change(c)
}

func clean(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, text)
	if len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "")
	}
	return text
}

func (s *Server) report(site *Site, r *http.Request, client, user string, v Verdict) {
	action := "alert"
	if v.Blocked {
		action = "block"
	}
	rules := v.Rules
	if len(rules) > 20 {
		rules = rules[:20]
	}
	// without the query: it can contain passwords and session numbers
	s.write(s.events, event{now(), site.Name, client, clean(plainHost(r.Host), 253), clean(r.Method, 20), clean(r.URL.Path, 200), action, rules, user})
}

func now() float64 {
	return float64(time.Now().UnixMilli()) / 1000
}

func (s *Server) write(file *os.File, value any) {
	line, err := json.Marshal(value)
	if err != nil || file == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if info, err := file.Stat(); err == nil && info.Size() > maxEvents {
		_ = file.Truncate(0)
	}
	_, _ = file.Write(append(line, '\n'))
}

func (s *Server) https(w http.ResponseWriter, r *http.Request) {
	client, portText, _ := net.SplitHostPort(r.RemoteAddr)
	host := plainHost(r.Host)
	if host == testHost && (client == "127.0.0.1" || client == "::1") {
		s.selfTest(w)
		return
	}
	if logon := s.cfg.logon; logon != nil && host == logon.Hosts[0] {
		if user, ok := s.signedIn(w, r, logon, client, host); ok {
			s.logonPage(w, user, client)
		}
		return
	}
	site := s.siteFor(host)
	if site == nil {
		page(w, http.StatusMisdirectedRequest, "There is no such web site here.")
		return
	}
	if site.Device != nil && !s.ownDevice(w, r, site, client, host) {
		return
	}
	user := ""
	if site.Login != nil {
		var ok bool
		if user, ok = s.signedIn(w, r, site, client, host); !ok {
			return
		}
	}
	port, _ := strconv.Atoi(portText)
	s.serve(w, r, site, site.proxy, client, user, port)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request, site *Site, proxy *httputil.ReverseProxy, client, user string, port int) {
	hidden(r)
	v, err := site.engine.Check(r, client, port)
	if v.done != nil {
		// not earlier: the body may still be read from files of the engine
		defer v.done()
	}
	s.count(site, func(c *siteStats) {
		c.Requests++
		if v.Hit {
			c.Attacks++
		}
		if v.Blocked {
			c.Blocked++
		}
		if err != nil {
			c.Errors++
		}
	})
	if err != nil {
		// the client went away or its request is broken, unchecked it does not go on
		page(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	if v.Hit {
		s.report(site, r, client, user, v)
	}
	if v.Blocked {
		// the rest of the body is of no interest
		w.Header().Set("Connection", "close")
		page(w, http.StatusForbidden, "The firewall has blocked this request because it looks like an attack.")
		return
	}
	if user != "" {
		r.Header.Set("X-Forwarded-User", user)
		r.Header.Set("Remote-User", user)
	}
	if v.answer != nil {
		check := func(a *http.Response) error {
			found, err := v.answer(a)
			if err != nil {
				return err
			}
			if !found.Hit {
				return nil
			}
			found.Blocked = found.Blocked && site.Answers == "block"
			s.count(site, func(c *siteStats) {
				c.Answers++
				if found.Blocked {
					c.Blocked++
				}
			})
			s.report(site, r, client, user, found)
			if found.Blocked {
				return errAnswer
			}
			return nil
		}
		r = r.WithContext(context.WithValue(r.Context(), checkKey{}, check))
	}
	proxy.ServeHTTP(w, r)
}

// http: certificates are renewed over plain HTTP, everything else is sent to HTTPS.
func (s *Server) http(w http.ResponseWriter, r *http.Request) {
	host := plainHost(r.Host)
	site := s.siteFor(host)
	if site == nil {
		page(w, http.StatusMisdirectedRequest, "There is no such web site here.")
		return
	}
	if strings.HasPrefix(r.URL.Path, acme) && !strings.Contains(r.URL.Path, "..") && site.acmeProxy != nil {
		client, portText, _ := net.SplitHostPort(r.RemoteAddr)
		port, _ := strconv.Atoi(portText)
		s.serve(w, r, site, site.acmeProxy, client, "", port)
		return
	}
	w.Header().Set("Location", "https://"+host+r.URL.RequestURI())
	w.WriteHeader(http.StatusPermanentRedirect)
}

// selfTest: does every site still recognise an attack?
func (s *Server) selfTest(w http.ResponseWriter) {
	result := map[string]bool{}
	for _, site := range s.cfg.Sites {
		r, _ := http.NewRequest("GET", "http://"+testHost+"/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20&q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("User-Agent", "Bergfried self test")
		r.Header.Set("Accept", "*/*")
		v, err := site.engine.Check(r, "192.0.2.1", 1)
		if v.done != nil {
			v.done()
		}
		result[site.ID] = err == nil && v.Hit
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"engine": engineName, "sites": result})
}

func (s *Server) writeStats() {
	if s.stats == nil {
		return
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	s.mu.Lock()
	data, err := json.Marshal(map[string]any{"updated": time.Now().Unix(), "started": s.started.Unix(), "memory": m.Sys, "sites": s.counts})
	s.mu.Unlock()
	if err == nil {
		// readers never see less than a whole document, trailing blanks are allowed
		if info, e := s.stats.Stat(); e == nil && info.Size() > int64(len(data)) {
			data = append(data, []byte(strings.Repeat(" ", int(info.Size())-len(data)))...)
		}
		_, _ = s.stats.WriteAt(data, 0)
	}
}

// become gives root away. The keys are in memory, the files stay open.
func become(name string) error {
	if name == "" || os.Getuid() != 0 {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}

func open(path string, flags int) *os.File {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, flags|os.O_CREATE, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	return f
}

func main() {
	config := flag.String("c", "/var/db/bergfried-waf/wafd.json", "configuration")
	check := flag.Bool("check", false, "only check the configuration")
	version := flag.Bool("version", false, "show the engine")
	flag.Parse()
	log.SetFlags(0)
	if *version {
		fmt.Println(engineName)
		return
	}
	cfg, err := load(*config)
	if err != nil {
		log.Fatal(err)
	}
	certs, err := certificates(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		fmt.Println("OK")
		return
	}
	s := &Server{cfg: cfg, started: time.Now(), counts: map[string]*siteStats{}, events: open(cfg.Events, os.O_WRONLY|os.O_APPEND), stats: open(cfg.Stats, os.O_RDWR), logons: open(cfg.Logons, os.O_WRONLY|os.O_APPEND)}
	quiet := log.New(io.Discard, "", 0) // failed handshakes of scanners
	server := func(h http.HandlerFunc) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: quiet}
	}
	secure, plain := server(s.https), server(s.http)
	secure.TLSConfig = perSite(s, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12})
	var secureOn, plainOn []net.Listener
	listen := func(addresses []string) (result []net.Listener) {
		for _, a := range addresses {
			l, err := net.Listen("tcp", a)
			if err != nil {
				log.Fatal(err)
			}
			result = append(result, l)
		}
		return
	}
	secureOn, plainOn = listen(cfg.HTTPS), listen(cfg.HTTP)
	if err := become(cfg.User); err != nil {
		log.Fatalf("user %s: %v", cfg.User, err)
	}
	for _, l := range secureOn {
		go func() { fatal(secure.ServeTLS(l, "", "")) }()
	}
	for _, l := range plainOn {
		go func() { fatal(plain.Serve(l)) }()
	}
	log.Printf("web application firewall: %d sites, %s", len(cfg.Sites), engineName)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	tick := time.NewTicker(15 * time.Second)
	for s.writeStats(); ; s.writeStats() {
		select {
		case <-tick.C:
		case <-stop:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = secure.Shutdown(ctx)
			_ = plain.Shutdown(ctx)
			s.writeStats()
			return
		}
	}
}

func fatal(err error) {
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

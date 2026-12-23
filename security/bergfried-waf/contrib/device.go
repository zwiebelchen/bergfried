package main

// Own devices only: the browser has to show a certificate of the own certificate authority. TLS makes sure
// that it has the key, everything else is decided per request, so that whoever has none sees a page that
// explains it and not an error of the browser.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Device is the proof that a site wants.
type Device struct {
	CA     string   `json:"ca"`     // PEM, one or several
	CRL    []string `json:"crl"`    // PEM, revoked certificates
	Exempt []string `json:"exempt"` // as for the sign-in
	Open   []string `json:"open"`

	pool    *x509.CertPool
	revoked map[string]bool
	free    *Login
	broken  bool
}

func (d *Device) prepare() error {
	d.free = &Login{Exempt: d.Exempt, Open: d.Open}
	if err := d.free.prepare(); err != nil {
		return err
	}
	var authorities []*x509.Certificate
	d.pool, d.revoked = x509.NewCertPool(), map[string]bool{}
	for rest := []byte(d.CA); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		authorities = append(authorities, c)
		d.pool.AddCert(c)
	}
	// without a usable authority nobody gets in, the other sites go on
	for _, text := range d.CRL {
		block, _ := pem.Decode([]byte(text))
		var list *x509.RevocationList
		if block != nil {
			list, _ = x509.ParseRevocationList(block.Bytes)
		}
		if list == nil {
			// only this site closes, waf.py reports it
			d.broken = true
			continue
		}
		for _, c := range authorities {
			if list.CheckSignatureFrom(c) == nil {
				for _, x := range list.RevokedCertificateEntries {
					d.revoked[string(list.RawIssuer)+x.SerialNumber.String()] = true
				}
			}
		}
	}
	return nil
}

// check returns the name of the device.
func (d *Device) check(state *tls.ConnectionState) (string, error) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return "", errors.New("no certificate")
	}
	if d.broken {
		return "", errors.New("the list of revoked certificates can not be read")
	}
	own := state.PeerCertificates[0]
	name := clean(own.Subject.CommonName, 100)
	between := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		between.AddCert(c)
	}
	chains, err := own.Verify(x509.VerifyOptions{Roots: d.pool, Intermediates: between, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		if time.Now().After(own.NotAfter) {
			return name, errors.New("the certificate has expired")
		}
		return name, errors.New("the certificate is not from the own authority or not for clients")
	}
	for _, chain := range chains {
		good := true
		for _, c := range chain {
			good = good && !d.revoked[string(c.RawIssuer)+c.SerialNumber.String()]
		}
		if good {
			return name, nil
		}
	}
	return name, errors.New("the certificate has been revoked")
}

// ownDevice answers the request itself and returns false when the device may not use the site.
func (s *Server) ownDevice(w http.ResponseWriter, r *http.Request, site *Site, client, host string) bool {
	if site.Device.free.free(r, client) {
		return true
	}
	if r.TLS == nil || s.siteFor(plainHost(r.TLS.ServerName)) != site {
		// a browser uses one connection for several sites with the same certificate: this one was never asked for its own
		page(w, http.StatusMisdirectedRequest, "Please open this site in a new window.")
		return false
	}
	name, err := site.Device.check(r.TLS)
	if err == nil {
		return true
	}
	if name != "" || strings.Contains(r.Header.Get("Accept"), "text/html") {
		s.write(s.events, event{Time: now(), Site: site.Name, Src: client, Host: host, Method: clean(r.Method, 20), Path: clean(r.URL.Path, 200), Action: "block", User: name,
			Rules: []Rule{{0, "device refused: " + err.Error()}}})
	}
	w.Header().Set("Connection", "close")
	page(w, http.StatusForbidden, "This site can only be opened on a device of the company: "+err.Error()+".")
	return false
}

// perSite asks for a certificate only where one is needed, otherwise every visitor would see the question.
func perSite(s *Server, base *tls.Config) *tls.Config {
	// one for each site and for good, they contain the keys to resume a connection
	configs := map[*Site]*tls.Config{}
	for _, site := range s.cfg.Sites {
		if site.Device != nil {
			c := base.Clone()
			c.ClientAuth, c.ClientCAs, c.NextProtos = tls.RequestClientCert, site.Device.pool, []string{"h2", "http/1.1"}
			configs[site] = c
		}
	}
	if len(configs) > 0 {
		base = base.Clone()
		base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			return configs[s.siteFor(plainHost(hello.ServerName))], nil
		}
	}
	return base
}

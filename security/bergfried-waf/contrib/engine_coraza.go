//go:build !nowaf

package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

const engineName = "Coraza with the OWASP Core Rule Set"

// rules of the core rule set that only count points or report the sum
func bookkeeping(id int) bool {
	return id < 910000 || id >= 949000 && id < 950000 || id >= 959000 && id < 960000 || id >= 980000
}

var contentTypes = []string{
	"application/x-www-form-urlencoded", "multipart/form-data", "multipart/related", "text/xml", "application/xml", "application/soap+xml",
	"application/json", "application/cloudevents+json", "application/cloudevents-batch+json", "application/merge-patch+json",
	"application/json-patch+json", "application/ld+json", "application/graphql", "application/octet-stream", "application/csp-report",
	"application/reports+json", "text/plain", "text/calendar", "text/vcard", "application/offset+octet-stream",
	"application/x-git-upload-pack-request", "application/x-git-receive-pack-request", "application/vnd.git-lfs+json",
}

type corazaEngine struct {
	waf coraza.WAF
}

func newEngine(s *Site) (Engine, error) {
	var d strings.Builder
	d.WriteString("Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\n")
	mode := "DetectionOnly"
	if s.Block {
		mode = "On"
	}
	fmt.Fprintf(&d, "SecRuleEngine %s\nSecRequestBodyAccess On\nSecResponseBodyAccess Off\nSecAuditEngine Off\n", mode)
	// what is beyond the limit passes without being looked at, large uploads have to work
	fmt.Fprintf(&d, "SecRequestBodyLimit %d\nSecRequestBodyInMemoryLimit %d\nSecRequestBodyLimitAction ProcessPartial\n",
		s.InspectBytes, min(s.InspectBytes, 128<<10))
	fmt.Fprintf(&d, "SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", s.Paranoia)
	// applications need more than GET and POST
	d.WriteString("SecAction \"id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE" +
		" PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT SEARCH CHECKOUT MKACTIVITY MERGE'\"\n")
	// and send more than forms: files, Git, container images. What the server behind takes for a form stays checked.
	d.WriteString("SecAction \"id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=")
	for i, x := range contentTypes {
		if i > 0 {
			d.WriteString(" ")
		}
		d.WriteString("|" + x + "|")
	}
	d.WriteString("'\"\n")
	// WebDAV and registries store files of any type this way
	d.WriteString("SecRule REQUEST_METHOD \"@streq PUT\" \"id:99999,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=920420\"\n")
	// the protocol of Git, a repository in the folder of a web site (/.git/config) stays forbidden
	d.WriteString("SecRule REQUEST_FILENAME \"@rx ^/.*[^/]\\.git/(?:info/(?:refs|lfs/[a-z/]+)|git-(?:upload|receive)-pack)$\" " +
		"\"id:99998,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=930130\"\n")
	for i, x := range s.exceptions {
		if x.Path != "" {
			fmt.Fprintf(&d, "SecRule REQUEST_FILENAME \"@beginsWith %s\" \"id:%d,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=%d\"\n", x.Path, 100000+i, x.Rule)
		}
	}
	d.WriteString("Include @owasp_crs/*.conf\n")
	for _, x := range s.exceptions {
		if x.Path == "" {
			fmt.Fprintf(&d, "SecRuleRemoveById %d\n", x.Rule)
		}
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(d.String()))
	if err != nil {
		return nil, err
	}
	return &corazaEngine{waf}, nil
}

func (e *corazaEngine) Check(r *http.Request, client string, port int) (Verdict, error) {
	tx := e.waf.NewTransaction()
	v := Verdict{}
	v.done = func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}
	stop := func(it *types.Interruption) (Verdict, error) {
		collect(tx, &v)
		v.Hit = v.Hit || it != nil
		if it != nil {
			v.Blocked = true
		}
		return v, nil
	}
	tx.ProcessConnection(client, port, "", 0)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	for k, values := range r.Header {
		for _, x := range values {
			tx.AddRequestHeader(k, x)
		}
	}
	// Go keeps these apart from the other headers
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	for _, x := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", x)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return stop(it)
	}
	if tx.IsRequestBodyAccessible() && !binary(r.Header.Values("Content-Type")) && r.Body != nil && r.Body != http.NoBody {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			return v, err
		}
		if it != nil {
			return stop(it)
		}
		seen, err := tx.RequestBodyReader()
		if err != nil {
			return v, err
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(seen, r.Body), r.Body}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return v, err
	}
	return stop(it)
}

func collect(tx types.Transaction, v *Verdict) {
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id == 949110 || id == 949111 {
			// the sum of all points is too high
			v.Hit = true
		}
		if bookkeeping(id) || m.Message() == "" || seen[id] {
			continue
		}
		seen[id] = true
		v.Rules = append(v.Rules, Rule{id, m.Message()})
	}
}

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
	waf     coraza.WAF
	answers bool
}

func newEngine(s *Site) (Engine, error) {
	var d strings.Builder
	d.WriteString("Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\n")
	mode, answers := "DetectionOnly", "Off"
	if s.Block {
		mode = "On"
	}
	if s.Answers != "" {
		answers = "On"
	}
	fmt.Fprintf(&d, "SecRuleEngine %s\nSecRequestBodyAccess On\nSecResponseBodyAccess %s\nSecAuditEngine Off\n", mode, answers)
	if s.Answers != "" {
		// pages, not data of programs: those can be endless
		fmt.Fprintf(&d, "SecResponseBodyMimeType text/html text/plain text/xml\nSecResponseBodyLimit %d\nSecResponseBodyLimitAction ProcessPartial\n", answerBytes)
	}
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
	return &corazaEngine{waf, s.Answers != ""}, nil
}

func (e *corazaEngine) Check(r *http.Request, client string, port int) (Verdict, error) {
	tx := e.waf.NewTransaction()
	v := Verdict{}
	v.done = func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}
	stop := func(it *types.Interruption) (Verdict, error) {
		collect(tx, &v, false)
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
	if e.answers {
		v.answer = func(a *http.Response) (Verdict, error) { return answer(tx, a) }
	}
	return stop(it)
}

// answer looks at what the web server sends back: error messages of databases, source code, back doors.
func answer(tx types.Transaction, a *http.Response) (Verdict, error) {
	v := Verdict{}
	stop := func(it *types.Interruption) (Verdict, error) {
		collect(tx, &v, true)
		v.Blocked = it != nil
		v.Hit = v.Hit || v.Blocked
		return v, nil
	}
	for k, values := range a.Header {
		for _, x := range values {
			tx.AddResponseHeader(k, x)
		}
	}
	if it := tx.ProcessResponseHeaders(a.StatusCode, a.Proto); it != nil {
		return stop(it)
	}
	if tx.IsResponseBodyAccessible() && tx.IsResponseBodyProcessable() && a.Body != nil && a.Body != http.NoBody {
		it, _, err := tx.ReadResponseBodyFrom(a.Body)
		if err != nil {
			return v, err
		}
		if it != nil {
			return stop(it)
		}
		seen, err := tx.ResponseBodyReader()
		if err != nil {
			return v, err
		}
		a.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(seen, a.Body), a.Body}
	}
	it, err := tx.ProcessResponseBody()
	if err != nil {
		return v, err
	}
	return stop(it)
}

// collect the rules that matched, those for answers have numbers from 950000 to 958999
func collect(tx types.Transaction, v *Verdict, answers bool) {
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id == 949110 || id == 949111 {
			// the sum of all points is too high
			v.Hit = v.Hit || !answers
		}
		if id == 959100 || id == 959101 {
			v.Hit = v.Hit || answers
		}
		if answers != (id >= 950000 && id < 960000) {
			continue
		}
		if bookkeeping(id) || m.Message() == "" || seen[id] {
			continue
		}
		seen[id] = true
		v.Rules = append(v.Rules, Rule{id, m.Message()})
	}
}

//go:build nowaf

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Stand-in for tests of everything around the engine (go build -tags nowaf), never part of a package.
const engineName = "test stub"

type stub struct{ site *Site }

func newEngine(s *Site) (Engine, error) { return &stub{s}, nil }

func (e *stub) Check(r *http.Request, client string, port int) (Verdict, error) {
	v := Verdict{done: func() {}}
	text, _ := url.QueryUnescape(r.RequestURI)
	if !binary(r.Header.Values("Content-Type")) && r.Body != nil && r.Body != http.NoBody {
		seen, err := io.ReadAll(io.LimitReader(r.Body, e.site.InspectBytes))
		if err != nil {
			return v, err
		}
		plain, _ := url.QueryUnescape(string(seen))
		text += "\n" + plain
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(seen), r.Body), r.Body}
	}
	for _, x := range []struct {
		id   int
		find string
	}{{942100, "union select"}, {941100, "<script"}, {930100, "../"}} {
		if !strings.Contains(strings.ToLower(text), x.find) {
			continue
		}
		skip := false
		for _, y := range e.site.exceptions {
			skip = skip || y.Rule == x.id && strings.HasPrefix(r.URL.Path, y.Path)
		}
		if !skip {
			v.Hit = true
			v.Rules = append(v.Rules, Rule{x.id, "stub " + x.find})
		}
	}
	v.Blocked = v.Hit && e.site.Block
	if e.site.Answers != "" {
		v.answer = func(a *http.Response) (Verdict, error) {
			v := Verdict{}
			if !strings.HasPrefix(a.Header.Get("Content-Type"), "text/") || a.Body == nil {
				return v, nil
			}
			seen, err := io.ReadAll(io.LimitReader(a.Body, answerBytes))
			if err != nil {
				return v, err
			}
			a.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(seen), a.Body), a.Body}
			if strings.Contains(string(seen), "You have an error in your SQL syntax") {
				v = Verdict{Hit: true, Blocked: e.site.Block, Rules: []Rule{{951230, "stub sql error"}}}
			}
			return v, nil
		}
	}
	return v, nil
}

package httpev

import (
	"testing"

	"ctz/internal/model"
)

func TestWebServer(t *testing.T) {
	ep := func(port int, server string) model.HTTPEndpoint {
		e := model.HTTPEndpoint{Port: port}
		if server != "" {
			e.Server = &server
		}
		return e
	}
	cases := []struct {
		name  string
		cands []Candidate
		eps   []model.HTTPEndpoint
		want  string // "" means nil
	}{
		{"nothing known", []Candidate{{Port: 80}}, []model.HTTPEndpoint{ep(80, "")}, ""},
		{"no web ports", nil, nil, ""},
		{"header only", []Candidate{{Port: 443}}, []model.HTTPEndpoint{ep(443, "nginx/1.24.0")}, "nginx/1.24.0"},
		{"nmap only, HTTP evidence off", []Candidate{{Port: 80, Product: "Apache httpd 2.4.58"}}, nil, "Apache httpd 2.4.58"},
		{"header wins over nmap on a port", []Candidate{{Port: 80, Product: "nginx 1.24.0"}}, []model.HTTPEndpoint{ep(80, "nginx/1.24.0")}, "nginx/1.24.0"},
		{"hidden header falls back to nmap", []Candidate{{Port: 80, Product: "Microsoft IIS httpd 10.0"}}, []model.HTTPEndpoint{ep(80, "")}, "Microsoft IIS httpd 10.0"},
		{"same server on two ports is listed once", []Candidate{{Port: 80, Product: "nginx 1.24.0"}, {Port: 443}},
			[]model.HTTPEndpoint{ep(80, ""), ep(443, "nginx/1.24.0")}, "nginx 1.24.0"},
		{"different servers in port order", []Candidate{{Port: 80}, {Port: 8443}},
			[]model.HTTPEndpoint{ep(8443, "Jetty(9.4.51)"), ep(80, "cloudflare")}, "cloudflare, Jetty(9.4.51)"},
	}
	for _, c := range cases {
		got := WebServer(c.cands, c.eps)
		if (got == nil) != (c.want == "") || (got != nil && *got != c.want) {
			t.Errorf("%s: got %v, want %q", c.name, deref(got), c.want)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

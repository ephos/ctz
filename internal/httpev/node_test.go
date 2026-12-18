package httpev

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNode2ShellBanners(t *testing.T) {
	for _, c := range []struct {
		header, value, want string
	}{
		{"server", "Node.js/22.23.3", NodeAffected},
		{"server", "Node.js/22.23.4", NodePatched},
		{"server", "Node.js/22.23.5", NodePatched},
		{"server", "Node.js/24.22.0", NodeAffected},
		{"server", "Node.js/24.22.1", NodePatched},
		{"server", "Node.js/26.12.0", NodeAffected},
		{"server", "Node.js/26.12.1", NodePatched},
		{"server", "Node.js/26.13.0", NodePatched},
		{"server", "Node.js/20.19.0", NodeAffected},
		{"server", "Node.js/27.0.0", NodeUnmapped},
		{"x-node-version", "v25.1.0", NodeAffected},
		{"x-nodejs-version", "24.22.1", NodePatched},
		{"x-powered-by", "Express", NodeUnknown},
		{"x-powered-by", "Next.js", NodeUnknown},
		{"server", "Node.js/24.22", NodeUnknown},
		{"server", "Node.js/24.22.0.1", NodeUnknown},
		{"server", "nginx/1.24.0", NodeInconclusive},
		{"content-encoding", "br", NodeInconclusive},
		{"content-security-policy", "connect-src https://node.example.com", NodeInconclusive},
		// An absent header must not count as a Node.js indicator.
		{"x-node-version", "", NodeInconclusive},
	} {
		if got := AssessNode2Shell(map[string]string{c.header: c.value}).Assessment; got != c.want {
			t.Errorf("%s: %q = %s, want %s", c.header, c.value, got, c.want)
		}
	}
}

func TestNode2ShellEvidence(t *testing.T) {
	// The worst banner wins when they conflict.
	r := AssessNode2Shell(map[string]string{"server": "Node.js/24.22.0", "x-powered-by": "Node.js/24.22.1"})
	if r.Assessment != NodeAffected || len(r.Evidence) != 2 {
		t.Errorf("conflict: %+v", r)
	}
	r = AssessNode2Shell(map[string]string{"x-node-version": "v18.1.0"})
	if ev := r.Evidence[0]; !ev.EndOfLife || ev.FixedVersion != nil || ev.Version != "18.1.0" || ev.Value != "v18.1.0" {
		t.Errorf("end of life: %+v", ev)
	}
	b, _ := json.Marshal(r.Evidence[0])
	if !strings.Contains(string(b), `"fixed_version":null`) || !strings.Contains(string(b), `"end_of_life":true`) {
		t.Errorf("versioned evidence JSON: %s", b)
	}
	b, _ = json.Marshal(AssessNode2Shell(map[string]string{"x-powered-by": "Express"}).Evidence[0])
	if string(b) != `{"header":"x-powered-by","value":"Express","assessment":"runtime_version_unknown"}` {
		t.Errorf("unversioned evidence JSON: %s", b)
	}
}

func TestFetchNode2Shell(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Node-Version", "v22.23.3")
	}))
	cand := candidateFor(t, srv)
	ep := Fetch(context.Background(), Client(2*time.Second), cand, Checks{Node2Shell: true})
	if ep.Node2Shell == nil || !ep.Node2Shell.Checked || ep.Node2Shell.Assessment != NodeAffected {
		t.Errorf("got %+v", ep.Node2Shell)
	}
	if ep := Fetch(context.Background(), Client(2*time.Second), cand, Checks{}); ep.Node2Shell != nil {
		t.Error("the assessment must be absent unless requested")
	}
	srv.Close()
	ep = Fetch(context.Background(), Client(2*time.Second), cand, Checks{Node2Shell: true})
	if ep.Node2Shell == nil || ep.Node2Shell.Checked || ep.Node2Shell.Assessment != NodeUnreachable {
		t.Errorf("unreachable: %+v", ep.Node2Shell)
	}
}

func TestScopedClientRedirects(t *testing.T) {
	var outside int
	out := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { outside++ }))
	defer out.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/in":
			fmt.Fprint(w, "ok")
		case "/leave":
			http.Redirect(w, r, out.URL, http.StatusFound) // 127.0.0.1, outside "localhost"
		default:
			http.Redirect(w, r, "/in", http.StatusFound)
		}
	}))
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	client := ScopedClient(2*time.Second, []string{"localhost"})
	if ep := Fetch(context.Background(), client, Candidate{URL: base, Scheme: "http"}, Checks{Node2Shell: true}); !ep.Reachable || *ep.StatusCode != 200 {
		t.Errorf("in-scope redirect should be followed: %+v", ep)
	}
	ep := Fetch(context.Background(), client, Candidate{URL: base + "/leave", Scheme: "http"}, Checks{Node2Shell: true})
	if !ep.Reachable || *ep.StatusCode != 302 || outside != 0 {
		t.Errorf("out-of-scope redirect must be recorded, not followed: %+v (outside hits: %d)", ep, outside)
	}
	if inDomains("notexample.com", []string{"example.com"}) || !inDomains("A.Example.com", []string{"example.com"}) {
		t.Error("domain matching is wrong")
	}
}

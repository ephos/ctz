package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctz/internal/model"
	"ctz/internal/runner"
	"ctz/internal/sanitize"
)

// A hostile page title must not reach the screen with its escape sequences,
// while the saved JSON keeps what the server actually sent.
func TestRemoteTextIsSanitizedForDisplayOnly(t *testing.T) {
	const evil = "Login \x1b[2J\x1b]0;pwn\a"
	ok, title := 200, evil
	raw := &model.Output{Domain: "example.com", Results: []model.TargetResult{{
		Target: "a.example.com", Resolved: true, Connected: true, Ports: []int{443},
		HTTP: model.HTTPResult{Checked: true, Endpoints: []model.HTTPEndpoint{{
			URL: "https://a.example.com", Port: 443, Reachable: true, StatusCode: &ok, Title: &title,
		}}},
	}}}
	shown := sanitize.Deep(raw)
	if v := renderHTTP(shown.Results[0]); strings.Contains(v, "\x1b[2J") || strings.Contains(v, "\x1b]0;") || strings.Contains(v, "\a") {
		t.Errorf("escape sequence reached the HTTP tab: %q", v)
	}

	m := New()
	m.cancel = func() {}
	m.cfg.OutJSON, m.cfg.OutDir = true, t.TempDir()
	next, _ := m.updateRunning(doneMsg{out: shown, raw: raw})
	got := next.(Model)
	if *got.out.Results[0].HTTP.Endpoints[0].Title != "Login [2J]0;pwn" {
		t.Errorf("displayed title = %q", *got.out.Results[0].HTTP.Endpoints[0].Title)
	}
	b, err := os.ReadFile(filepath.Join(m.cfg.OutDir, "connectivity-results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Results []struct {
			HTTP struct {
				Endpoints []struct{ Title string } `json:"endpoints"`
			} `json:"http"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Results[0].HTTP.Endpoints[0].Title != evil {
		t.Errorf("saved title = %q, want the raw value", saved.Results[0].HTTP.Endpoints[0].Title)
	}
	if st, _ := os.Stat(filepath.Join(m.cfg.OutDir, "connectivity-results.json")); st.Mode().Perm() != 0o600 {
		t.Errorf("results file mode = %v, want 0600", st.Mode().Perm())
	}

	e := sanitize.Deep(runner.Event{Msg: "nmap: \x1b[31mboom", Done: &raw.Results[0]})
	if e.Msg != "nmap: [31mboom" || *e.Done.HTTP.Endpoints[0].Title != "Login [2J]0;pwn" {
		t.Errorf("event not sanitized: %q", e.Msg)
	}
}

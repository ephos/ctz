package tui

import (
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"ctz/internal/httpev"
	"ctz/internal/model"
)

func TestChildTogglesFollowTheirParent(t *testing.T) {
	f := newFormFor(func(string) (string, error) { return "", errors.New("missing") }, func(string) string { return "" })
	press := func(label string) {
		f.cursor, _ = fieldByLabel(t, f, label)
		f.update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	}
	on := func(label string) bool { _, fd := fieldByLabel(t, f, label); return fd.on }
	for child, parent := range map[string]string{"Node2Shell": "HTTP evidence", "NemesIIS": "HTTP evidence", "Nuclei headless": "Nuclei"} {
		if on(child) {
			t.Errorf("%s should start off", child)
		}
		if on(parent) {
			press(parent)
		}
		press(child)
		if !on(child) || !on(parent) {
			t.Errorf("turning %s on should turn %s on", child, parent)
		}
		press(parent)
		if on(child) || on(parent) {
			t.Errorf("turning %s off should turn %s off", parent, child)
		}
	}
}

func TestNode2ShellInResults(t *testing.T) {
	ok := 200
	ep := func(banner string) model.HTTPEndpoint {
		n := httpev.AssessNode2Shell(map[string]string{"server": banner})
		return model.HTTPEndpoint{URL: "https://a.example.com", Port: 443, Reachable: true, StatusCode: &ok, Node2Shell: &n}
	}
	r := model.TargetResult{Target: "a.example.com", Resolved: true, Connected: true,
		HTTP: model.HTTPResult{Checked: true, Endpoints: []model.HTTPEndpoint{ep("Node.js/22.23.4"), ep("Node.js/22.23.3")}}}
	for name, v := range map[string]string{"summary": renderSummary(nil, r, 100, nil), "overview": renderOverview(r, nseRun{}, 100), "http": renderHTTP(r)} {
		if v = ansi.ReplaceAllString(v, ""); !strings.Contains(v, "Node.js 22.23.3 potentially affected by CVE-2026-111497") {
			t.Errorf("%s does not show the affected version:\n%s", name, v)
		}
	}
	r.HTTP.Endpoints = []model.HTTPEndpoint{{}}
	if nodeSummary(r) != "" {
		t.Error("nothing should show when the check did not run")
	}
}

func TestNemesIISInResults(t *testing.T) {
	ok := 200
	n := httpev.AssessNemesIIS(true, nil, nil, "Microsoft IIS httpd 8.5")
	r := model.TargetResult{Target: "a.example.com", Resolved: true, Connected: true, HTTP: model.HTTPResult{Checked: true,
		Endpoints: []model.HTTPEndpoint{{URL: "https://a.example.com", Port: 443, Reachable: true, StatusCode: &ok, NemesIIS: &n}}}}
	for name, v := range map[string]string{"summary": renderSummary(nil, r, 100, nil), "overview": renderOverview(r, nseRun{}, 100), "http": renderHTTP(r)} {
		if v = ansi.ReplaceAllString(v, ""); !strings.Contains(v, "IIS found: verify CVE-2026-142748 patch (pre-2016 server") {
			t.Errorf("%s does not show the IIS finding:\n%s", name, v)
		}
	}
}

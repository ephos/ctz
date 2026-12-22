package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"ctz/internal/checkpoint"
	"ctz/internal/config"
	"ctz/internal/httpev"
	"ctz/internal/model"
	"ctz/internal/report"
	"ctz/internal/runner"
	"ctz/internal/verify"
)

// Keep every test away from the real sign-off file in the user's config.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ctz-tui-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CONFIG_HOME", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func featureOutput() *model.Output {
	php := model.HTTPEndpoint{URL: "https://d.example.com", Port: 443, Reachable: true,
		PHPCVEFindings: httpev.AssessPHPCVE(map[string]string{"x-powered-by": "PHP/8.2.10"})}
	nginx := "nginx/1.24.0"
	return &model.Output{
		Domain:       "example.com",
		ToolMetadata: model.ToolMetadata{SchemaVersion: "2.0"},
		Results: []model.TargetResult{
			{Target: "a.example.com", IPAddress: "192.0.2.1", Resolved: true, Connected: true, Ports: []int{80}, WebServer: &nginx},
			{Target: "b.example.com", IPAddress: "192.0.2.2", Resolved: true, Ports: []int{}},
			{Target: "c.example.com", IPAddress: "192.0.2.3", Resolved: true, Connected: true, Ports: []int{3389}},
			{Target: "d.example.com", IPAddress: "192.0.2.4", Resolved: true, Connected: true, Ports: []int{443},
				HTTP: model.HTTPResult{Checked: true, Endpoints: []model.HTTPEndpoint{php}}},
		},
		PrioritizationHint: []model.Hint{
			{Target: "c.example.com", SeverityHint: "critical", Category: "rdp", Reason: "RDP exposed"},
			{Target: "a.example.com", SeverityHint: "low", Category: "tls", Reason: "cert"},
		},
	}
}

func featureModel(t *testing.T) Model {
	t.Helper()
	m := newModel(filepath.Join(t.TempDir(), "verified.json"))
	m.showDeps = false
	m.cfg.OutDir = t.TempDir()
	m.showOutput(featureOutput())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	return next.(Model)
}

func typeKeys(m Model, keys string) Model {
	for _, r := range keys {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(Model)
	}
	return m
}

func listedNames(m Model) string {
	var names []string
	for _, i := range m.listed() {
		names = append(names, strings.TrimSuffix(m.out.Results[i].Target, ".example.com"))
	}
	return strings.Join(names, ",")
}

func TestFilterSortSearch(t *testing.T) {
	m := featureModel(t)
	if got := listedNames(m); got != "a,b,c,d" {
		t.Fatalf("default list = %s", got)
	}
	m = typeKeys(m, "c")
	if got := listedNames(m); got != "a,c,d" {
		t.Errorf("connected only = %s", got)
	}
	m = typeKeys(m, "f") // high or critical hint, or an open verification item
	if got := listedNames(m); got != "c,d" {
		t.Errorf("flagged = %s", got)
	}
	if v := m.View(); !strings.Contains(v, "showing 2 of 4") || !strings.Contains(v, "flagged only") || !strings.Contains(v, "connected only") {
		t.Errorf("header should describe the filters:\n%s", v)
	}
	m = typeKeys(m, "cf")
	m = typeKeys(m, "o")
	if got := listedNames(m); got != "c,d,a,b" { // critical, open item (high), low, none
		t.Errorf("sorted by severity = %s", got)
	}
	m = typeKeys(m, "o")

	// Selection follows the target, not the row number.
	m = press(press(press(m, tea.KeyDown), tea.KeyDown), tea.KeyDown) // d
	m = typeKeys(m, "f")
	if r, _ := m.selected(); r.Target != "d.example.com" {
		t.Errorf("selection should stay on d, got %s", r.Target)
	}
	m = typeKeys(m, "f")

	// Search: letters that are shortcuts elsewhere are just text here.
	m = typeKeys(m, "/")
	if !m.searching {
		t.Fatal("/ should open the search box")
	}
	m = typeKeys(m, "d.")
	if m.showDeps || m.phase != phaseResults {
		t.Fatal("typing d in the search box must not open the dependency popup")
	}
	if got := listedNames(m); got != "d" {
		t.Errorf("search d. = %s", got)
	}
	m = press(m, tea.KeyEnter)
	if m.searching || listedNames(m) != "d" {
		t.Errorf("enter should keep the filter: searching=%v list=%s", m.searching, listedNames(m))
	}
	m = press(typeKeys(m, "/"), tea.KeyEsc)
	if listedNames(m) != "a,b,c,d" {
		t.Errorf("esc should clear the search: %s", listedNames(m))
	}
	for query, want := range map[string]string{"nginx": "a", "3389": "c", "192.0.2.2": "b", "zzz": ""} {
		s := press(typeKeys(typeKeys(m, "/"), query), tea.KeyEnter)
		if got := listedNames(s); got != want {
			t.Errorf("search %q = %q, want %q", query, got, want)
		}
		if want == "" && !strings.Contains(s.View(), "no targets match") {
			t.Error("an empty result should say so")
		}
	}
}

func TestSignOffAndWorklist(t *testing.T) {
	m := featureModel(t)

	m = typeKeys(m, "v") // a.example.com has nothing to verify
	if m.picker != nil || !strings.Contains(m.status, "nothing to verify") {
		t.Fatalf("no popup expected: picker=%v status=%q", m.picker, m.status)
	}
	m = press(press(press(m, tea.KeyDown), tea.KeyDown), tea.KeyDown) // d
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "? VERIFY PHP 8.2.10") || !strings.Contains(v, "? d.example.com") {
		t.Fatalf("unverified item should show as a question, not an alarm:\n%s", v)
	}

	m = typeKeys(m, "6")
	if v := ansi.ReplaceAllString(m.detail.View(), ""); !strings.Contains(v, "1 to verify · 0 signed off") || !strings.Contains(v, "d.example.com  PHP 8.2.10  to verify") || !strings.Contains(v, "php -v") {
		t.Errorf("worklist tab:\n%s", v)
	}
	m = typeKeys(m, "1")

	m = typeKeys(m, "v")
	if m.picker == nil || !strings.Contains(m.View(), "Sign off: d.example.com") {
		t.Fatal("v should open the sign-off popup")
	}
	m = typeKeys(m, "p")
	m = press(m, tea.KeyEsc)
	if m.picker != nil {
		t.Fatal("esc should close the popup")
	}
	r, _ := m.selected()
	if verify.Status(r, verify.PHP) != verify.Patched {
		t.Fatalf("sign-off not applied: %+v", r.Verification)
	}
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "✓ PHP 8.2.10 PATCHED") || strings.Contains(v, "? VERIFY") || strings.Contains(v, "? d.example.com") {
		t.Errorf("patched item should show as settled:\n%s", v)
	}
	if verify.Status(m.raw.Results[3], verify.PHP) != verify.Patched {
		t.Error("the copy that gets saved should carry the sign-off")
	}
	if listedNames(typeKeys(m, "f")) != "c" {
		t.Error("a signed-off target should drop out of the flagged filter")
	}

	// It is saved with the results, and remembered for the next scan.
	m = typeKeys(m, "s")
	data, err := os.ReadFile(m.openPath)
	if err != nil || !strings.Contains(string(data), `"verification"`) || !strings.Contains(string(data), `"status": "patched"`) {
		t.Errorf("saved JSON should include the sign-off: %v", err)
	}
	next := newModel(m.store.Path())
	next.showOutput(featureOutput())
	if verify.Status(next.out.Results[3], verify.PHP) != verify.Patched {
		t.Error("sign-off should carry over to a later scan")
	}

	// Saving again updates that file instead of adding another.
	first := m.openPath
	m = typeKeys(m, "s")
	if saved, _ := filepath.Glob(filepath.Join(m.cfg.OutDir, "connectivity-results-*.json")); len(saved) != 1 || saved[0] != first {
		t.Errorf("saved files = %v, want only %s", saved, first)
	}

	// Export.
	m = typeKeys(m, "e")
	for _, ext := range []string{".md", ".csv"} {
		p := filepath.Join(m.cfg.OutDir, "ctz-worklist"+ext)
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", p, err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(m.cfg.OutDir, "ctz-worklist.md"))
	if !strings.Contains(string(md), "- [x] **d.example.com**: PHP 8.2.10, patched") {
		t.Errorf("exported worklist:\n%s", md)
	}

	// Marking it vulnerable turns it red and reopens it; clearing resets it.
	m = typeKeys(m, "vx")
	m = press(m, tea.KeyEsc)
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "✗ PHP 8.2.10 VULNERABLE") {
		t.Errorf("vulnerable badge missing:\n%s", v)
	}
	m = typeKeys(m, "vu")
	m = press(m, tea.KeyEsc)
	if r, _ := m.selected(); len(r.Verification) != 0 {
		t.Errorf("u should clear the sign-off: %+v", r.Verification)
	}
}

func TestOpenSavedResults(t *testing.T) {
	dir := t.TempDir()
	path, err := report.Save(featureOutput(), dir)
	if err != nil {
		t.Fatal(err)
	}
	m := newModel("")
	if err := m.openSaved(path); err != nil {
		t.Fatal(err)
	}
	if m.phase != phaseResults || len(m.out.Results) != 4 || listedNames(m) != "a,b,c,d" {
		t.Errorf("opened results: phase=%v targets=%d", m.phase, len(m.out.Results))
	}
	if err := m.openSaved(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing file should be an error")
	}

	// From the form, ctrl+o lists the saved scans in the output directory.
	f := newModel("")
	f.showDeps = false
	_, od := fieldByLabel(t, f.form, "Output directory")
	od.input.SetValue(dir)
	f = openBrowserKey(t, f)
	if f.browser == nil || len(f.browser.files) == 0 || f.browser.files[0].Path != path {
		t.Fatalf("ctrl+o should list the saved file: %+v", f.browser)
	}
	if got := press(f, tea.KeyEnter); got.phase != phaseResults || got.out == nil || got.browser != nil {
		t.Errorf("enter should open the file: phase=%v", got.phase)
	}
}

// openBrowserKey presses ctrl+o and delivers the listing it starts.
func openBrowserKey(t *testing.T, m Model) Model {
	t.Helper()
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlO})
	if cmd == nil {
		t.Fatal("ctrl+o should start listing saved scans")
	}
	next, _ = next.Update(cmd())
	return next.(Model)
}

func TestBrowseAndReviewAnOlderScan(t *testing.T) {
	dir := t.TempDir()
	latest, err := report.Save(featureOutput(), dir)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(latest)
	old := filepath.Join(dir, "november", "acme.json")
	os.MkdirAll(filepath.Dir(old), 0o700)
	prev := featureOutput()
	prev.Results = prev.Results[:3]
	if err := report.SaveAs(prev, old); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	os.Chtimes(old, past, past)
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{`), 0o600)

	m := newModel("")
	m.showDeps = false
	if err := m.openSaved(latest); err != nil {
		t.Fatal(err)
	}
	m = openBrowserKey(t, m)
	var paths []string
	for _, f := range m.browser.files {
		paths = append(paths, f.Path)
	}
	if strings.Join(paths, ",") != latest+","+old {
		t.Fatalf("listed %v, want the two scans, newest first", paths)
	}
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "acme.json") || !strings.Contains(v, "3 target(s) · 1 critical") {
		t.Errorf("popup:\n%s", v)
	}
	m = press(press(m, tea.KeyDown), tea.KeyEnter)
	if len(m.out.Results) != 3 || m.browser != nil {
		t.Fatalf("older scan not opened: %d targets", len(m.out.Results))
	}

	// Saving goes back to the opened file and leaves the latest scan alone.
	m = typeKeys(m, "s")
	if after, _ := os.ReadFile(latest); string(after) != string(before) {
		t.Error("saving an older scan must not replace the latest one")
	}
	if !strings.Contains(m.status, "acme.json") {
		t.Errorf("status = %q", m.status)
	}

	// A path can be typed; a bad one is reported in the popup.
	m = typeKeys(openBrowserKey(t, m), "/")
	m.browser.input.SetValue(filepath.Join(dir, "missing.json"))
	m = press(m, tea.KeyEnter)
	if m.browser == nil || !strings.Contains(m.browser.err, "cannot open") {
		t.Fatal("a missing file should be reported in the popup")
	}
	m.browser.input.SetValue(latest)
	if m = press(m, tea.KeyEnter); len(m.out.Results) != 4 {
		t.Error("a typed path should open")
	}
}

func TestPrioritiesFilter(t *testing.T) {
	m := featureModel(t)
	for _, out := range []*model.Output{m.out, m.raw} {
		out.PrioritizationHint = append(out.PrioritizationHint,
			model.Hint{Target: "https://d.example.com/login", SeverityHint: "high", Category: "PHP CVE Exposure", Reason: "php"},
			model.Hint{Target: "https://d.example.com", SeverityHint: "low", Category: "HTTP Security Headers", Reason: "csp"},
			model.Hint{Target: "http://a.example.com:8080", SeverityHint: "low", Category: "HTTP Security Headers", Reason: "csp"},
			model.Hint{Target: "cdn.example.net:443", SeverityHint: "high", Category: "nuclei", Reason: "elsewhere"})
	}
	m = typeKeys(m, "p")
	v := ansi.ReplaceAllString(m.View(), "")
	for _, want := range []string{"CRITICAL", "PHP CVE Exposure", "2 finding(s) on 2 target(s)", "1 more on hosts"} {
		if !strings.Contains(v, want) {
			t.Errorf("popup lacks %q:\n%s", want, v)
		}
	}
	// Rows: CRITICAL, rdp, HIGH, PHP, LOW, headers, tls.
	m = typeKeys(m, "jjj ")
	if got := listedNames(m); got != "d" {
		t.Errorf("PHP filter = %s", got)
	}
	m = typeKeys(m, "kkk ") // the whole critical severity as well
	if got := listedNames(m); got != "c,d" {
		t.Errorf("critical + PHP = %s", got)
	}
	m = press(m, tea.KeyEnter)
	if v := m.View(); m.priorities != nil || !strings.Contains(v, "showing 2 of 4 · critical rdp + high PHP CVE Exposure") {
		t.Errorf("header should name the filter:\n%s", v)
	}

	// The Hints tab follows the filter.
	m = typeKeys(press(m, tea.KeyDown), "5")
	if v := ansi.ReplaceAllString(m.detail.View(), ""); !strings.Contains(v, "Showing 1 of 2 hints") || strings.Contains(v, "csp") {
		t.Errorf("hints tab:\n%s", v)
	}

	// Once signed off as patched, the finding is no longer a priority.
	m = press(typeKeys(m, "vp"), tea.KeyEsc)
	if got := listedNames(m); got != "c" {
		t.Errorf("after sign-off = %s", got)
	}
	m = press(typeKeys(m, "pu"), tea.KeyEsc)
	if got := listedNames(m); got != "a,b,c,d" {
		t.Errorf("cleared = %s", got)
	}
}

func TestFilterBySeverity(t *testing.T) {
	// Number keys pick a severity directly, and add up.
	m := typeKeys(featureModel(t), "p1")
	if got := listedNames(m); got != "c" {
		t.Errorf("critical = %s", got)
	}
	m = typeKeys(m, "4")
	if got := listedNames(m); got != "a,c" {
		t.Errorf("critical + low = %s", got)
	}
	m = typeKeys(m, "1") // again takes it out
	if got := listedNames(m); got != "a" {
		t.Errorf("low = %s", got)
	}
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "[x] 4 LOW") || !strings.Contains(v, "[ ] 3 MEDIUM") {
		t.Errorf("popup:\n%s", v)
	}
	m = press(m, tea.KeyEnter)
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "Findings (1 of 1, filtered)") {
		t.Errorf("the Summary tab should follow the filter:\n%s", v)
	}

	// Enter alone picks the highlighted row, but not after clearing.
	if got := listedNames(press(typeKeys(featureModel(t), "p"), tea.KeyEnter)); got != "c" {
		t.Errorf("enter on critical = %s", got)
	}
	if got := listedNames(press(typeKeys(m, "pu"), tea.KeyEnter)); got != "a,b,c,d" {
		t.Errorf("cleared = %s", got)
	}
}

func TestListMarkers(t *testing.T) {
	m := featureModel(t)
	m.raw.PrioritizationHint = append(m.raw.PrioritizationHint,
		model.Hint{Target: "https://d.example.com", SeverityHint: "high", Category: "PHP CVE Exposure"},
		model.Hint{Target: "https://d.example.com", SeverityHint: "medium", Category: "tls"})
	m.showOutput(m.raw)
	if got := strings.Join(m.worst, ","); got != "low,,critical,high" {
		t.Errorf("worst severities = %s", got)
	}
	for i, want := range []string{"●", "○", "●", "?"} {
		if got := ansi.ReplaceAllString(marker(m.out.Results[i], m.worst[i]), ""); got != want {
			t.Errorf("marker %d = %s, want %s", i, got, want)
		}
	}
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "? to verify (v)") {
		t.Errorf("legend missing:\n%s", v)
	}
	// Signing off the PHP finding leaves the medium one as the worst.
	m = press(press(press(m, tea.KeyDown), tea.KeyDown), tea.KeyDown)
	m = press(typeKeys(m, "vp"), tea.KeyEsc)
	if got := ansi.ReplaceAllString(marker(m.out.Results[3], m.worst[3]), ""); m.worst[3] != "medium" || got != "●" {
		t.Errorf("after sign-off: %s %s", m.worst[3], got)
	}
}

func TestHintHost(t *testing.T) {
	for in, want := range map[string]string{
		"a.example.com": "a.example.com", "http://A.example.com:8080/x": "a.example.com",
		"a.example.com:443": "a.example.com", "2001:db8::1": "2001:db8::1", "https://[2001:db8::1]:8443": "2001:db8::1",
	} {
		if got := hintHost(in); got != want {
			t.Errorf("hintHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProgressWithSeveralTargets(t *testing.T) {
	m := newModel("")
	m.showDeps = false
	m.phase, m.stages = phaseRunning, map[string]stageInfo{}
	m.events = make(chan tea.Msg, 16)
	send := func(e runner.Event) {
		next, _ := m.Update(eventMsg(e))
		m = next.(Model)
	}
	send(runner.Event{Index: 1, Total: 3, Target: "a.example.com"})
	send(runner.Event{Index: 2, Total: 3, Target: "b.example.com"})
	send(runner.Event{Target: "b.example.com", Stage: runner.Stages[1], Partial: &model.TargetResult{Target: "b.example.com"}})
	v := ansi.ReplaceAllString(m.View(), "")
	if !strings.Contains(v, "Testing 2 targets at once (0/3 done)") || !strings.Contains(v, "b.example.com  "+runner.Stages[1]) || !strings.Contains(v, "a.example.com  starting") {
		t.Errorf("progress with two active targets:\n%s", v)
	}
	done := model.TargetResult{Target: "b.example.com", Resolved: true, Connected: true}
	send(runner.Event{Target: "b.example.com", Done: &done})
	send(runner.Event{Target: "b.example.com", Finished: true})
	if len(m.active) != 1 || m.active[0] != "a.example.com" || m.finished != 1 || len(m.out.Results) != 1 {
		t.Errorf("after one finished: active=%v finished=%d", m.active, m.finished)
	}
	if v := ansi.ReplaceAllString(m.View(), ""); !strings.Contains(v, "Testing a.example.com (1/3 done)") {
		t.Errorf("single active target:\n%s", v)
	}
	// A target left out of the results still counts as finished.
	send(runner.Event{Target: "a.example.com", Finished: true})
	if len(m.active) != 0 || m.finished != 2 {
		t.Errorf("active=%v finished=%d", m.active, m.finished)
	}
	// Results arriving out of order are listed by name.
	early := model.TargetResult{Target: "0.example.com", Resolved: true}
	send(runner.Event{Target: early.Target, Done: &early})
	if m.out.Results[0].Target != "0.example.com" {
		t.Errorf("results should stay sorted: %s first", m.out.Results[0].Target)
	}
}

// The whole results screen must fit the terminal, at any width, with and
// without the search box.
func TestResultsScreenFitsTerminal(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {100, 30}, {140, 40}, {200, 50}} {
		m := featureModel(t)
		next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		m = next.(Model)
		for name, mm := range map[string]Model{"plain": m, "searching": typeKeys(m, "/"), "status": typeKeys(m, "v")} {
			lines := strings.Split(mm.View(), "\n")
			if len(lines) > size[1] {
				t.Errorf("%dx%d %s: view is %d rows tall", size[0], size[1], name, len(lines))
			}
			for _, l := range lines {
				if w := lipgloss.Width(l); w > size[0] {
					t.Errorf("%dx%d %s: a row is %d columns wide: %q", size[0], size[1], name, w, ansi.ReplaceAllString(l, ""))
					break
				}
			}
		}
	}
}

func TestLiveScanTimingAndTitle(t *testing.T) {
	for d, want := range map[time.Duration]string{45 * time.Second: "45s", 185 * time.Second: "3m05s", 3725 * time.Second: "1h02m"} {
		if got := clock(d); got != want {
			t.Errorf("clock(%v) = %q, want %q", d, got, want)
		}
	}

	clockNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	m := newModel("")
	m.showDeps = false
	m.now = func() time.Time { return clockNow }
	m.phase, m.stages, m.started = phaseRunning, map[string]stageInfo{}, clockNow
	m.events = make(chan tea.Msg, 16)
	var cmds []tea.Cmd
	send := func(e runner.Event) {
		next, c := m.Update(eventMsg(e))
		m = next.(Model)
		cmds = append(cmds, c)
	}

	clockNow = clockNow.Add(20 * time.Second) // enumeration took 20s
	if got := m.timing(); got != "elapsed 20s" {
		t.Errorf("before any target: %q", got)
	}
	send(runner.Event{Index: 1, Total: 10, Target: "a.example.com"})
	clockNow = clockNow.Add(60 * time.Second)
	send(runner.Event{Target: "a.example.com", Finished: true})
	// One target per minute, nine left.
	if got := m.timing(); got != "elapsed 1m20s · about 9 min left" {
		t.Errorf("after one of ten: %q", got)
	}
	if !strings.Contains(ansi.ReplaceAllString(m.View(), ""), "elapsed 1m20s · about 9 min left") {
		t.Error("the running view should show the timing")
	}
	if got := m.bar.Percent(); got != 0.1 {
		t.Errorf("bar target = %v, want 0.1", got)
	}
	// The Finished update batches the window title with the bar animation.
	if !hasWindowTitle(cmds[len(cmds)-1], "ctz 1/10") {
		t.Error("window title should show progress")
	}

	for i := 0; i < 9; i++ {
		send(runner.Event{Target: "x", Finished: true})
	}
	if got := m.timing(); strings.Contains(got, "left") {
		t.Errorf("no estimate once every target is done: %q", got)
	}

	// The bar animates: a frame message moves it and asks for the next frame.
	frame := m.bar.SetPercent(0.5)()
	next, c := m.Update(frame)
	if _, ok := frame.(progress.FrameMsg); !ok || c == nil || next.(Model).bar.Percent() != 0.5 {
		t.Errorf("progress frames should be handled while running: %T", frame)
	}

	clockNow = clockNow.Add(100 * time.Second)
	m.cancel = func() {}
	next, c = m.Update(doneMsg{out: featureOutput(), raw: featureOutput()})
	got := next.(Model)
	if got.took != 180*time.Second || !strings.Contains(ansi.ReplaceAllString(got.status, ""), "scan finished in 3m00s") {
		t.Errorf("finish: took=%v status=%q", got.took, got.status)
	}
	if !hasWindowTitle(c, "ctz · done · 4 targets") {
		t.Error("window title should say the scan is done")
	}
}

// hasWindowTitle runs a command (and the commands of a batch) looking for a
// window-title message with the given text.
func hasWindowTitle(c tea.Cmd, want string) bool {
	if c == nil {
		return false
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- c() }()
	var msg tea.Msg
	select {
	case msg = <-done:
	case <-time.After(200 * time.Millisecond): // a command that waits for scan events
		return false
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			if hasWindowTitle(sub, want) {
				return true
			}
		}
		return false
	}
	return fmt.Sprintf("%v", msg) == want
}

func TestProgressWhileZonesAreStillEnumerating(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	m := newModel("")
	m.showDeps = false
	m.now = func() time.Time { return now }
	m.phase, m.stages, m.started, m.enumerating = phaseRunning, map[string]stageInfo{}, now, true
	m.events = make(chan tea.Msg, 16)
	send := func(e runner.Event) {
		next, _ := m.Update(eventMsg(e))
		m = next.(Model)
	}
	view := func() string { return ansi.ReplaceAllString(m.View(), "") }

	// First zone released: two targets known, more zones to come.
	send(runner.Event{Queued: 2, Enumerating: true})
	send(runner.Event{Index: 1, Total: 2, Target: "a.example.com"})
	now = now.Add(30 * time.Second)
	send(runner.Event{Target: "a.example.com", Finished: true})
	if v := view(); !strings.Contains(v, "(1/2+ done)") && !strings.Contains(v, "1/2+ targets done") {
		t.Errorf("the total should be marked as a lower bound:\n%s", v)
	}
	if got := m.timing(); got != "elapsed 30s · more targets may be added" {
		t.Errorf("no time estimate while zones are still being enumerated: %q", got)
	}
	send(runner.Event{Index: 2, Total: 2, Target: "b.example.com"})
	send(runner.Event{Target: "b.example.com", Finished: true})
	if v := view(); !strings.Contains(v, "Enumerating the next zone (2/2+ targets done)") || !strings.Contains(v, "Waiting for the next zone to finish enumerating") {
		t.Errorf("idle workers while a zone enumerates:\n%s", v)
	}

	// Last zone released: the total is final and the estimate comes back.
	send(runner.Event{Queued: 6, Enumerating: false})
	if m.total != 6 || m.enumerating || m.bar.Percent() != 2.0/6.0 {
		t.Errorf("total=%d enumerating=%v bar=%v", m.total, m.enumerating, m.bar.Percent())
	}
	send(runner.Event{Index: 3, Total: 6, Target: "c.example.com"})
	if v := view(); !strings.Contains(v, "(2/6 done)") || !strings.Contains(m.timing(), "left") {
		t.Errorf("final total and estimate expected: %q\n%s", m.timing(), v)
	}
}

func TestOverallAndZoneProgressBars(t *testing.T) {
	m := newModel("")
	m.showDeps = false
	m.phase, m.stages, m.enumerating = phaseRunning, map[string]stageInfo{}, true
	m.events = make(chan tea.Msg, 16)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	m = next.(Model)
	send := func(e runner.Event) {
		next, _ := m.Update(eventMsg(e))
		m = next.(Model)
	}
	view := func() string { return ansi.ReplaceAllString(m.View(), "") }
	near := func(got, want float64) bool { return got > want-0.001 && got < want+0.001 }

	// The zone count arrives first, so both bars show while the first zone is
	// still being enumerated.
	send(runner.Event{Zones: 4})
	if v := view(); !strings.Contains(v, "Overall") || !strings.Contains(v, "0 of 4 zones done") || !strings.Contains(v, "first zone · enumerating") {
		t.Fatalf("both bars should show from the start:\n%s", v)
	}
	if len(m.log) != 0 {
		t.Errorf("the zone count is not a log line: %v", m.log)
	}

	// Zone one of four is enumerated: 2 targets.
	send(runner.Event{ZoneReady: true, Zone: "one.test", ZoneTargets: 2, Zones: 4})
	send(runner.Event{Queued: 2, Enumerating: true})
	if v := view(); !strings.Contains(v, "Overall") || !strings.Contains(v, "0 of 4 zones done") || !strings.Contains(v, "one.test · 0/2 targets") {
		t.Fatalf("two bars expected with several zones:\n%s", v)
	}
	send(runner.Event{Index: 1, Total: 2, Target: "a.one.test", Zone: "one.test"})
	send(runner.Event{Target: "a.one.test", Zone: "one.test", Finished: true})
	// Half of one zone out of four.
	if !near(m.overall.Percent(), 0.125) || !near(m.bar.Percent(), 0.5) {
		t.Errorf("overall=%v zone=%v, want 0.125 and 0.5", m.overall.Percent(), m.bar.Percent())
	}

	// Zone two arrives while zone one is still being scanned: the zone bar
	// stays on zone one and the overall bar does not move backwards.
	before := m.overall.Percent()
	send(runner.Event{ZoneReady: true, Zone: "two.test", ZoneTargets: 10, Zones: 4})
	send(runner.Event{Queued: 12, Enumerating: true})
	if m.overall.Percent() < before || !near(m.bar.Percent(), 0.5) || !strings.Contains(view(), "one.test · 1/2 targets") {
		t.Errorf("a new zone must not disturb the bars: overall=%v zone=%v", m.overall.Percent(), m.bar.Percent())
	}
	send(runner.Event{Target: "b.one.test", Zone: "one.test", Finished: true})
	if v := view(); !strings.Contains(v, "1 of 4 zones done") || !strings.Contains(v, "two.test · 0/10 targets") || !near(m.overall.Percent(), 0.25) || !near(m.bar.Percent(), 0) {
		t.Errorf("zone one done, zone two current: overall=%v zone=%v\n%s", m.overall.Percent(), m.bar.Percent(), v)
	}

	// A zone whose hosts were all found earlier counts as done at once.
	send(runner.Event{ZoneReady: true, Zone: "three.test", ZoneTargets: 0, Zones: 4})
	if !near(m.overall.Percent(), 0.5) || !strings.Contains(view(), "2 of 4 zones done") {
		t.Errorf("an empty zone should count as done: overall=%v", m.overall.Percent())
	}
	for i := 0; i < 10; i++ {
		send(runner.Event{Target: "x.two.test", Zone: "two.test", Finished: true})
	}
	if v := view(); !strings.Contains(v, "next zone · enumerating") || !near(m.overall.Percent(), 0.75) {
		t.Errorf("waiting for the last zone: overall=%v\n%s", m.overall.Percent(), v)
	}
	send(runner.Event{ZoneReady: true, Zone: "four.test", ZoneTargets: 1, Zones: 4})
	send(runner.Event{Queued: 13, Enumerating: false})
	send(runner.Event{Target: "four.test", Zone: "four.test", Finished: true})
	if v := view(); !near(m.overall.Percent(), 1) || !strings.Contains(v, "4 of 4 zones done") || !strings.Contains(v, "all zones · done") {
		t.Errorf("finished: overall=%v\n%s", m.overall.Percent(), v)
	}

	// The running screen fits the terminal with two bars.
	for _, size := range [][2]int{{80, 24}, {120, 30}, {200, 50}} {
		next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		lines := strings.Split(next.(Model).View(), "\n")
		if len(lines) > size[1] {
			t.Errorf("%dx%d: running view is %d rows tall", size[0], size[1], len(lines))
		}
		for _, l := range lines {
			if w := lipgloss.Width(l); w > size[0] {
				t.Errorf("%dx%d: a row is %d columns wide", size[0], size[1], w)
				break
			}
		}
	}

	// One zone: a single bar, as before.
	one := newModel("")
	one.showDeps = false
	one.phase, one.stages = phaseRunning, map[string]stageInfo{}
	one.events = make(chan tea.Msg, 4)
	n1, _ := one.Update(eventMsg(runner.Event{ZoneReady: true, Zone: "one.test", ZoneTargets: 4, Zones: 1}))
	n1, _ = n1.(Model).Update(eventMsg(runner.Event{Queued: 4}))
	n1, _ = n1.(Model).Update(eventMsg(runner.Event{Target: "a", Zone: "one.test", Finished: true}))
	if got := n1.(Model); strings.Contains(ansi.ReplaceAllString(got.View(), ""), "Overall") || !near(got.bar.Percent(), 0.25) {
		t.Errorf("a single zone should show one bar: bar=%v", got.bar.Percent())
	}
}

func TestRestoredTargetsDoNotSkewTheEstimate(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	m := newModel("")
	m.showDeps = false
	m.now = func() time.Time { return now }
	m.phase, m.stages, m.started = phaseRunning, map[string]stageInfo{}, now
	m.events = make(chan tea.Msg, 16)
	send := func(e runner.Event) {
		next, _ := m.Update(eventMsg(e))
		m = next.(Model)
	}
	// 10 targets, 6 of them restored from a checkpoint at once.
	send(runner.Event{Queued: 10})
	for i := 0; i < 6; i++ {
		send(runner.Event{Target: fmt.Sprintf("r%d.example.com", i), Finished: true, Restored: true})
	}
	if m.finished != 6 || m.restored != 6 || m.timing() != "elapsed 0s" {
		t.Fatalf("finished=%d restored=%d timing=%q", m.finished, m.restored, m.timing())
	}
	send(runner.Event{Index: 7, Total: 10, Target: "a.example.com"})
	now = now.Add(10 * time.Minute)
	send(runner.Event{Target: "a.example.com", Finished: true})
	// One target scanned in 10 minutes, 3 left: 30 minutes, not 10*3/7.
	if got := m.timing(); got != "elapsed 10m00s · about 30 min left" {
		t.Errorf("timing = %q", got)
	}
}

// promptModel is a form about to scan new.example into a directory that holds
// an unfinished scan of old.example. No scan tool is run: PATH holds only a
// stub nmap that fails.
func promptModel(t *testing.T) (m Model, dir string) {
	t.Helper()
	bin := t.TempDir()
	for _, tool := range []string{"nmap", "subfinder", "dig"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	dir = t.TempDir()
	saved := config.Default()
	saved.Domain, saved.OutJSON = "old.example", true
	raw, _ := json.Marshal(saved)
	cp, err := checkpoint.Open(dir, map[string]string{"zones": "old.example"}, checkpoint.Fresh)
	if err != nil {
		t.Fatal(err)
	}
	cp.SaveConfig(raw)
	cp.SaveTarget(checkpoint.Target{Target: "a.old.example", Zone: "old.example"})
	cp.Close()
	m = featureModel(t)
	m.phase, m.showDeps = phaseForm, false
	for _, fd := range m.form.fields {
		switch fd.label {
		case "Domain":
			fd.input.SetValue("new.example")
		case "Output directory":
			fd.input.SetValue(dir)
		}
	}
	return m, dir
}

func pressKey(m Model, k tea.KeyType) Model {
	next, _ := m.Update(tea.KeyMsg{Type: k})
	return next.(Model)
}

func TestRunAsksBeforeTouchingAnUnfinishedScan(t *testing.T) {
	m, dir := promptModel(t)
	m = pressKey(m, tea.KeyCtrlR)
	if m.resume == nil || m.phase != phaseForm {
		t.Fatalf("an unfinished scan must be asked about: phase=%v err=%q", m.phase, m.form.err)
	}
	for _, want := range []string{"Unfinished scan found", "old.example", "1 target(s)", "Resume it", "Discard it"} {
		if !strings.Contains(m.View(), want) {
			t.Errorf("popup lacks %q:\n%s", want, m.View())
		}
	}
	m = pressKey(m, tea.KeyEsc)
	if m.resume != nil || m.phase != phaseForm {
		t.Error("esc should go back to the form")
	}
	if info, ok, _ := checkpoint.Inspect(dir); !ok || info.Done != 1 {
		t.Error("esc must leave the checkpoint alone")
	}
}

func TestResumePromptResumesByDefault(t *testing.T) {
	m, _ := promptModel(t)
	m = pressKey(pressKey(m, tea.KeyCtrlR), tea.KeyEnter)
	if m.phase != phaseRunning {
		t.Fatalf("scan not started: %q", m.form.err)
	}
	defer waitDone(m)
	if m.cfg.Domain != "old.example" || !m.cfg.Resume {
		t.Errorf("should continue the old scan: domain=%q resume=%v", m.cfg.Domain, m.cfg.Resume)
	}
}

func TestResumePromptDiscardStartsTheFormsScan(t *testing.T) {
	m, dir := promptModel(t)
	m = pressKey(pressKey(pressKey(m, tea.KeyCtrlR), tea.KeyDown), tea.KeyEnter)
	if m.phase != phaseRunning {
		t.Fatalf("scan not started: %q", m.form.err)
	}
	if m.cfg.Domain != "new.example" {
		t.Errorf("should scan the form's zone, got %q", m.cfg.Domain)
	}
	waitDone(m)
	if info, ok, _ := checkpoint.Inspect(dir); ok && (info.Done != 0 || info.Zones[0] != "new.example") {
		t.Errorf("the old checkpoint should be gone: %+v", info)
	}
}

func TestRunWithoutAnUnfinishedScanDoesNotAsk(t *testing.T) {
	m, dir := promptModel(t)
	if err := checkpoint.Discard(dir); err != nil {
		t.Fatal(err)
	}
	m = pressKey(m, tea.KeyCtrlR)
	if m.resume != nil || m.phase != phaseRunning {
		t.Fatalf("should start at once: phase=%v err=%q", m.phase, m.form.err)
	}
	waitDone(m)
}

// waitDone cancels a started scan and waits for it to end.
func waitDone(m Model) {
	m.cancel()
	for {
		if _, ok := (<-m.events).(doneMsg); ok {
			return
		}
	}
}

func TestResumeUsesTheCheckpointsOptionsNotTheForms(t *testing.T) {
	dir := t.TempDir()
	started := config.Default()
	started.DomainsFile, started.ServiceVersion, started.HTTPEvidence, started.NemesIIS, started.Nuclei, started.OutJSON = "/tmp/zones.txt", true, true, true, true, true
	raw, _ := json.Marshal(started)
	cp, err := checkpoint.Open(dir, map[string]string{"zones": "example.com"}, checkpoint.Fresh)
	if err != nil {
		t.Fatal(err)
	}
	cp.SaveConfig(raw)
	cp.Close()

	form := config.Default() // the form as it is when the TUI is reopened
	form.Domain, form.OutDir, form.Resume, form.Concurrency, form.IPInfoKey = "other.example", dir, true, 6, "key"
	got, note := resumeConfig(form)
	if got.DomainsFile != "/tmp/zones.txt" || got.Domain != "" || !got.ServiceVersion || !got.HTTPEvidence || !got.NemesIIS || !got.Nuclei || !got.OutJSON {
		t.Errorf("scan options should come from the checkpoint: %+v", got)
	}
	if !got.Resume || got.OutDir != dir || got.Concurrency != 6 || got.IPInfoKey != "key" || note == "" {
		t.Errorf("output directory, key and pacing stay the form's: %+v note=%q", got, note)
	}

	// Resume off, or no checkpoint: the form is used as it is.
	form.Resume = false
	if got, note := resumeConfig(form); got != form || note != "" {
		t.Errorf("resume off must not touch the form's options: %+v", got)
	}
	form.Resume, form.OutDir = true, t.TempDir()
	if got, note := resumeConfig(form); got != form || note != "" {
		t.Errorf("no checkpoint: %+v", got)
	}

	// A checkpoint from an earlier ctz: result-shaping options are restored,
	// zones and the later stages come from the form.
	old := t.TempDir()
	oc, _ := checkpoint.Open(old, map[string]string{"zones": "a.example.com,b.example.com", "ports": "80", "service_version": "true", "waf": "true"}, checkpoint.Fresh)
	oc.Close()
	form = config.Default()
	form.DomainsFile, form.OutDir, form.Resume, form.Zap, form.OutJSON = "zones.txt", old, true, true, true
	got, _ = resumeConfig(form)
	if got.DomainsFile != "zones.txt" || got.Ports != "80" || !got.ServiceVersion || !got.WAF || got.HTTPEvidence || !got.Zap || !got.OutJSON {
		t.Errorf("earlier checkpoint: %+v", got)
	}
}

func TestResumeCommandNeedsACheckpointAndZones(t *testing.T) {
	if err := Resume(t.TempDir(), "", "", 0); err == nil || !strings.Contains(err.Error(), "nothing to resume") {
		t.Errorf("err = %v", err)
	}
	old := t.TempDir()
	oc, _ := checkpoint.Open(old, map[string]string{"zones": "a.example.com,b.example.com", "ports": "80"}, checkpoint.Fresh)
	oc.Close()
	if err := Resume(old, "", "", 0); err == nil || !strings.Contains(err.Error(), "--domains-file") {
		t.Errorf("err = %v", err)
	}
}

package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"ctz/internal/model"
)

func pagingModel(t *testing.T, targets, endpoints int) Model {
	t.Helper()
	ok := 200
	var eps []model.HTTPEndpoint
	for i := 0; i < endpoints; i++ {
		eps = append(eps, model.HTTPEndpoint{URL: fmt.Sprintf("https://h.example.com:%d", 8000+i), Port: 8000 + i, Reachable: true, StatusCode: &ok})
	}
	out := &model.Output{}
	for i := 0; i < targets; i++ {
		out.Results = append(out.Results, model.TargetResult{
			Target: fmt.Sprintf("h%02d.example.com", i), Resolved: true, Connected: true,
			HTTP: model.HTTPResult{Checked: true, Endpoints: eps},
		})
	}
	m := New()
	m.showDeps = false
	m.out, m.phase = out, phaseResults
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	return next.(Model)
}

func press(m Model, k tea.KeyType) Model {
	next, _ := m.Update(tea.KeyMsg{Type: k})
	return next.(Model)
}

func TestPagingScrollsLongDetail(t *testing.T) {
	m := pagingModel(t, 60, 12) // the Summary tab is taller than the pane
	if !m.detailScrolls() {
		t.Fatal("test needs a detail pane that overflows")
	}
	if !strings.Contains(m.View(), "↕ 0%") {
		t.Error("scroll position should be shown when the detail overflows")
	}
	m = press(m, tea.KeyPgDown)
	if m.detail.YOffset == 0 || m.cursor != 0 {
		t.Errorf("pgdn should scroll the detail, not move the list: yoffset=%d cursor=%d", m.detail.YOffset, m.cursor)
	}
	m = press(m, tea.KeyPgUp)
	if m.detail.YOffset != 0 {
		t.Errorf("pgup should scroll back to the top: yoffset=%d", m.detail.YOffset)
	}
}

func TestPagingMovesListWhenDetailFits(t *testing.T) {
	m := pagingModel(t, 60, 0)
	m.tab = 2 // TLS: one line, nothing to scroll
	m.refreshDetail()
	if m.detailScrolls() {
		t.Fatal("test needs a detail pane that fits")
	}
	if strings.Contains(m.View(), "↕") {
		t.Error("no scroll position should be shown when the detail fits")
	}
	page := m.listRows()
	m = press(m, tea.KeyPgDown)
	if m.cursor != page {
		t.Errorf("pgdn should move one page down the list: cursor=%d, want %d", m.cursor, page)
	}
	for i := 0; i < 10; i++ {
		m = press(m, tea.KeyPgDown)
	}
	if m.cursor != 59 {
		t.Errorf("pgdn should stop at the last target: cursor=%d", m.cursor)
	}
	m = press(m, tea.KeyPgUp)
	if m.cursor != 59-page {
		t.Errorf("pgup should move one page up: cursor=%d, want %d", m.cursor, 59-page)
	}
	for i := 0; i < 10; i++ {
		m = press(m, tea.KeyPgUp)
	}
	if m.cursor != 0 {
		t.Errorf("pgup should stop at the first target: cursor=%d", m.cursor)
	}
}

func TestWebServerShownAndConnectedOnlyToggle(t *testing.T) {
	ws := "nginx/1.24.0"
	r := model.TargetResult{Target: "a.example.com", IPAddress: "192.0.2.1", Resolved: true, Connected: true, WebServer: &ws}
	for name, v := range map[string]string{"summary": renderSummary(nil, r, 100, nil), "overview": renderOverview(r, nseRun{}, 100)} {
		if !strings.Contains(ansi.ReplaceAllString(v, ""), "nginx/1.24.0") {
			t.Errorf("%s does not show the web server:\n%s", name, v)
		}
	}
	r.WebServer = nil
	if strings.Contains(strings.ToLower(ansi.ReplaceAllString(renderSummary(nil, r, 100, nil), "")), "web server") {
		t.Error("no web server line should show when none is known")
	}

	f := newForm()
	_, d := fieldByLabel(t, f, "Domain")
	d.input.SetValue("example.com")
	if cfg, err := f.config(); err != nil || cfg.ConnectedOnly {
		t.Errorf("connected-only should default off: %v %v", err, cfg.ConnectedOnly)
	}
	f.cursor, _ = fieldByLabel(t, f, "Connected targets only")
	f.update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if cfg, err := f.config(); err != nil || !cfg.ConnectedOnly {
		t.Errorf("toggle should turn connected-only on: %v %v", err, cfg.ConnectedOnly)
	}

	m := pagingModel(t, 3, 0)
	n := 4
	m.out.ToolMetadata.ExcludedTargets = &n
	if !strings.Contains(m.View(), "4 not connected, left out") {
		t.Error("results header should say how many targets were left out")
	}
}

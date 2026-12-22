package tui

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	xansi "github.com/charmbracelet/x/ansi"

	"ctz/internal/model"
	"ctz/internal/runner"
)

func treeResults() []model.TargetResult {
	san, enum := model.ViaSAN, model.ViaEnumeration
	return []model.TargetResult{ // sorted by name, as in a real output
		{Target: "api.x.com", DiscoveredFrom: "x.com", DiscoveredVia: enum},
		{Target: "deep.x.com", DiscoveredFrom: "new.x.com", DiscoveredVia: san},
		{Target: "new.x.com", DiscoveredFrom: "api.x.com", DiscoveredVia: san},
		{Target: "www.x.com", DiscoveredFrom: "x.com", DiscoveredVia: enum},
		{Target: "x.com"},
	}
}

func drawn(rs []model.TargetResult, listed, ranks []int) []string {
	view, branches := treeOrder(rs, listed, ranks)
	var out []string
	for i, idx := range view {
		out = append(out, branches[i]+rs[idx].Target)
	}
	return out
}

func TestTreeOrder(t *testing.T) {
	rs := treeResults()
	all := []int{0, 1, 2, 3, 4}
	for _, tc := range []struct {
		name          string
		listed, ranks []int
		want          []string
	}{
		{"by name", all, nil, []string{"x.com", "├ api.x.com", "│ └ new.x.com", "│   └ deep.x.com", "└ www.x.com"}},
		{"group moves as one", all, []int{0, 3, 0, 1, 0}, []string{"x.com", "├ api.x.com", "│ └ new.x.com", "│   └ deep.x.com", "└ www.x.com"}},
		{"riskier sibling first", all, []int{0, 1, 0, 3, 0}, []string{"x.com", "├ www.x.com", "└ api.x.com", "  └ new.x.com", "    └ deep.x.com"}},
		{"parent filtered out", []int{0, 1, 3}, nil, []string{"api.x.com", "└ deep.x.com", "www.x.com"}},
	} {
		if got := drawn(rs, tc.listed, tc.ranks); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
	loop := []model.TargetResult{{Target: "a", DiscoveredFrom: "b"}, {Target: "b", DiscoveredFrom: "a"}, {Target: "c", DiscoveredFrom: "c"}}
	if got, _ := treeOrder(loop, []int{0, 1, 2}, nil); len(got) != 3 {
		t.Errorf("a circular file lost targets: %v", got)
	}
}

func TestSidebarTreeWhileScanning(t *testing.T) {
	m := newModel(filepath.Join(t.TempDir(), "v.json"))
	m.width, m.height, m.phase = 120, 40, phaseRunning
	send := func(r model.TargetResult) {
		n, _ := m.Update(eventMsg(runner.Event{Target: r.Target, Done: &r}))
		m = n.(Model)
	}
	rs := treeResults()
	send(rs[3])
	send(rs[4])
	m.cursor = 1 // www.x.com
	for _, r := range rs[:3] {
		send(r) // inserted above the selection
	}
	if r, _ := m.selected(); r.Target != "www.x.com" {
		t.Errorf("selection moved to %q", r.Target)
	}
	m.resizeDetail()
	body := xansi.Strip(m.resultsBody())
	for _, want := range []string{"├ ○ api.x.com", "│ └ ○ new.x.com SAN", "└ ○ www.x.com"} {
		if !strings.Contains(body, want) {
			t.Errorf("sidebar lacks %q:\n%s", want, body)
		}
	}
	if v := renderOverview(rs[2], nseRun{}, 80); !strings.Contains(xansi.Strip(v), "certificate SAN on api.x.com") {
		t.Errorf("overview does not say how the target was found:\n%s", v)
	}
}

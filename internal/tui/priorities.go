package tui

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"ctz/internal/model"
	"ctz/internal/verify"
)

// ---- which target a hint belongs to ----

// hintHost is the lower-case host a hint is about. Hints name their target as
// a bare host, host:port or a URL, depending on the check that raised them.
func hintHost(target string) string {
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(target)
}

// hintsByHost groups the hints of a result set by host, in one pass.
func hintsByHost(out *model.Output) map[string][]model.Hint {
	by := map[string][]model.Hint{}
	for _, h := range out.PrioritizationHint {
		host := hintHost(h.Target)
		by[host] = append(by[host], h)
	}
	return by
}

// hintChecks maps the hint categories that can be signed off to their check.
var hintChecks = map[string]string{
	"PHP CVE Exposure":    verify.PHP,
	"Node2Shell Exposure": verify.Node2Shell,
	"NemesIIS Exposure":   verify.NemesIIS,
}

// settled reports whether h was signed off on r as patched or accepted, so it
// no longer counts as something to act on.
func settled(r model.TargetResult, h model.Hint) bool {
	check, ok := hintChecks[h.Category]
	if !ok {
		return false
	}
	st := verify.Status(r, check)
	return st == verify.Patched || st == verify.Accepted
}

// openHints returns hs without the settled ones.
func openHints(r model.TargetResult, hs []model.Hint) []model.Hint {
	var out []model.Hint
	for _, h := range hs {
		if !settled(r, h) {
			out = append(out, h)
		}
	}
	return out
}

// ---- the priorities filter ----

// hintKey is one kind of finding: a severity and category pair.
type hintKey struct{ severity, category string }

func keyOf(h model.Hint) hintKey { return hintKey{h.SeverityHint, h.Category} }

// priorityRow is a line of the priorities popup. A row without a category
// stands for its whole severity.
type priorityRow struct {
	key      hintKey
	findings int
	targets  int
}

// priorities is the popup that summarizes findings and filters by them.
type priorities struct {
	cursor  int
	changed bool // the filter was changed since the popup opened
}

// severityKeys are the severities in the order their number keys select them.
var severityKeys = []string{"critical", "high", "medium", "low", "info"}

// priorityRows counts the open findings on the listed results by severity and
// category, worst first. elsewhere is how many are on hosts that have no result.
func priorityRows(out *model.Output) (rows []priorityRow, elsewhere int) {
	if out == nil {
		return nil, 0
	}
	by := hintsByHost(out)
	total := map[hintKey]*priorityRow{}
	for _, sev := range severityKeys { // listed even when the scan found none
		total[hintKey{sev, ""}] = &priorityRow{key: hintKey{sev, ""}}
	}
	hosts := map[string]bool{}
	for _, r := range out.Results {
		host := strings.ToLower(r.Target)
		if hosts[host] {
			continue
		}
		hosts[host] = true
		seen := map[hintKey]bool{}
		for _, h := range openHints(r, by[host]) {
			for _, k := range []hintKey{{h.SeverityHint, ""}, keyOf(h)} {
				row := total[k]
				if row == nil {
					row = &priorityRow{key: k}
					total[k] = row
				}
				row.findings++
				if !seen[k] {
					seen[k] = true
					row.targets++
				}
			}
		}
	}
	for host, hs := range by {
		if !hosts[host] {
			elsewhere += len(hs)
		}
	}
	for _, row := range total {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ra, rb := sevRank[a.key.severity], sevRank[b.key.severity]; ra != rb {
			return ra > rb
		}
		if a.key.severity != b.key.severity {
			return a.key.severity < b.key.severity
		}
		if (a.key.category == "") != (b.key.category == "") {
			return a.key.category == ""
		}
		if a.targets != b.targets {
			return a.targets > b.targets
		}
		return a.key.category < b.key.category
	})
	return rows, elsewhere
}

// rowSelected reports whether a row is part of the filter; a severity row is
// when all of its categories are.
func (m *Model) rowSelected(rows []priorityRow, row priorityRow) bool {
	if row.key.category != "" {
		return m.hintFilter[row.key]
	}
	if row.findings == 0 {
		return false
	}
	for _, r := range rows {
		if r.key.severity == row.key.severity && r.key.category != "" && !m.hintFilter[r.key] {
			return false
		}
	}
	return true
}

// matchesHintFilter reports whether a target has a finding of a chosen kind.
func (m *Model) matchesHintFilter(hs []model.Hint) bool {
	if len(m.hintFilter) == 0 {
		return true
	}
	for _, h := range hs {
		if m.hintFilter[keyOf(h)] {
			return true
		}
	}
	return false
}

// hintFilterLabel words the chosen kinds for the header.
func (m *Model) hintFilterLabel() string {
	var keys []hintKey
	for k := range m.hintFilter {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := sevRank[keys[i].severity], sevRank[keys[j].severity]; a != b {
			return a > b
		}
		return keys[i].category < keys[j].category
	})
	const shown = 2
	var parts []string
	for i, k := range keys {
		if i == shown {
			parts = append(parts, fmt.Sprintf("%d more", len(keys)-shown))
			break
		}
		parts = append(parts, k.severity+" "+k.category)
	}
	return strings.Join(parts, " + ")
}

// toggleRow adds a row to the filter or takes it out. A severity row stands
// for all of its categories.
func (m *Model) toggleRow(rows []priorityRow, row priorityRow) {
	on := !m.rowSelected(rows, row)
	next := map[hintKey]bool{}
	for k := range m.hintFilter {
		next[k] = true
	}
	for _, r := range rows {
		if r.key.category == "" || (r.key != row.key && (row.key.category != "" || r.key.severity != row.key.severity)) {
			continue
		}
		if on {
			next[r.key] = true
		} else {
			delete(next, r.key)
		}
	}
	m.hintFilter = next
	m.afterFilterChange()
}

func (m Model) updatePriorities(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows, _ := priorityRows(m.out)
	cur := max(0, min(m.priorities.cursor, len(rows)-1))
	changed := m.priorities.changed
	switch msg.String() {
	case "up", "k":
		cur = max(0, cur-1)
	case "down", "j":
		cur = max(0, min(len(rows)-1, cur+1))
	case " ", "x":
		if len(rows) == 0 {
			break
		}
		changed = true
		m.toggleRow(rows, rows[cur])
	case "1", "2", "3", "4", "5":
		sev := severityKeys[msg.String()[0]-'1']
		for i, r := range rows {
			if r.key == (hintKey{sev, ""}) {
				cur, changed = i, true
				m.toggleRow(rows, r)
			}
		}
	case "u":
		m.hintFilter, changed = nil, true
		m.afterFilterChange()
	case "enter":
		// Enter on a row picks it when nothing was picked another way.
		if !changed && len(m.hintFilter) == 0 && len(rows) > 0 {
			m.toggleRow(rows, rows[cur])
		}
		m.priorities = nil
		return m, nil
	case "esc", "p", "q":
		m.priorities = nil
		return m, nil
	}
	m.priorities = &priorities{cursor: cur, changed: changed}
	return m, nil
}

// window returns the range of n rows to draw so that cursor stays visible.
func window(cursor, n, height int) (from, to int) {
	height = max(1, height)
	if cursor >= height {
		from = cursor - height + 1
	}
	return from, min(n, from+height)
}

// severityLabel is a severity's name with the number key that selects it.
func severityLabel(sev string) string {
	for i, s := range severityKeys {
		if s == sev {
			return fmt.Sprintf("%d %s", i+1, strings.ToUpper(sev))
		}
	}
	return strings.ToUpper(sev)
}

func (m Model) renderPriorities() string {
	rows, elsewhere := priorityRows(m.out)
	width := max(30, min(depBoxWidth, m.width-4))
	var lines []string
	add := func(s string) { lines = append(lines, s) }
	add(styleHeading.Render("Priorities"))
	add(styleSubtle.Render("Open findings across all targets. Choose some to list only the targets that have them."))
	add("")
	cur := max(0, min(m.priorities.cursor, len(rows)-1))
	from, to := window(cur, len(rows), m.height-13)
	for i := from; i < to; i++ {
		row := rows[i]
		marker := "  "
		if i == cur {
			marker = styleSelected.Render("▌ ")
		}
		box := "[ ] "
		if m.rowSelected(rows, row) {
			box = styleGood.Render("[x] ")
		}
		var name string
		if row.key.category == "" {
			name = lipgloss.NewStyle().Bold(true).Foreground(sevColor(row.key.severity)).Render(fmt.Sprintf("%-32s", severityLabel(row.key.severity)))
		} else {
			name = fmt.Sprintf("  %-30s", row.key.category)
		}
		add(marker + box + name + styleSubtle.Render(fmt.Sprintf("  %4d finding(s) on %d target(s)", row.findings, row.targets)))
	}
	if elsewhere > 0 {
		add(styleSubtle.Render(fmt.Sprintf("%d more on hosts that are not in the target list; see the JSON.", elsewhere)))
	}
	add("")
	add(fmt.Sprintf("Showing %d of %d targets", len(m.listed()), len(m.out.Results)))
	add(styleHelp.Render("1-5 severity · ↑/↓ choose · space toggle · u clear · enter apply · esc close"))
	return stylePane.BorderForeground(colAccent).Padding(1, 2).Width(width).Render(clipLines(lines, width-4))
}

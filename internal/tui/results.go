package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	xansi "github.com/charmbracelet/x/ansi"

	"ctz/internal/model"
	"ctz/internal/report"
	"ctz/internal/sanitize"
	"ctz/internal/verify"
)

// ---- which targets are listed, and in what order ----

var sevRankList = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// targetRank scores a target for sorting and for the "flagged" filter: its
// worst open hint, with an open verification item counting as high. hs are the
// target's open hints.
func targetRank(r model.TargetResult, hs []model.Hint) int {
	rank := 0
	for _, h := range hs {
		rank = max(rank, sevRankList[h.SeverityHint])
	}
	if verify.OpenCount(r) > 0 {
		rank = max(rank, sevRankList["high"])
	}
	return rank
}

// computeView returns the targets to list, as indexes into out.Results,
// after the search, filters and sort order are applied, and the tree branch to
// draw before each.
func (m *Model) computeView() ([]int, []string) {
	view := []int{}
	if m.out == nil {
		return view, nil
	}
	query := strings.ToLower(strings.TrimSpace(m.search.Value()))
	ranks := make([]int, len(m.out.Results))
	by := hintsByHost(m.out)
	for i, r := range m.out.Results {
		hs := openHints(r, by[strings.ToLower(r.Target)])
		ranks[i] = targetRank(r, hs)
		switch {
		case !m.matchesHintFilter(hs):
		case m.hideDown && !r.Connected:
		case m.flagged && ranks[i] < sevRankList["high"]:
		case query != "" && !matches(r, query):
		default:
			view = append(view, i)
		}
	}
	if !m.bySeverity {
		ranks = nil
	}
	return treeOrder(m.out.Results, view, ranks)
}

// treeOrder arranges the listed results so that each follows the target it was
// discovered from, and returns the branch to draw before each. A target whose
// parent is not listed goes under its nearest listed ancestor, or at the top
// level. With ranks, targets that share a parent are ordered by the highest
// rank in their group, so a group stays together and moves as one.
func treeOrder(rs []model.TargetResult, listed []int, ranks []int) (view []int, branches []string) {
	byName := make(map[string]int, len(rs))
	for i, r := range rs {
		byName[strings.ToLower(r.Target)] = i
	}
	shown := make(map[int]bool, len(listed))
	for _, i := range listed {
		shown[i] = true
	}
	const top = -1
	children := map[int][]int{}
	for _, i := range listed {
		parent, at := top, i
		for visited := map[int]bool{i: true}; ; {
			p, ok := byName[strings.ToLower(rs[at].DiscoveredFrom)]
			if !ok || visited[p] {
				break
			}
			if shown[p] {
				parent = p
				break
			}
			visited[p] = true
			at = p
		}
		children[parent] = append(children[parent], i)
	}
	group := map[int]int{} // highest rank in each target's group
	var rate func(i int) int
	rate = func(i int) int {
		if g, ok := group[i]; ok {
			return g
		}
		group[i] = ranks[i]
		for _, c := range children[i] {
			group[i] = max(group[i], rate(c))
		}
		return group[i]
	}
	view = make([]int, 0, len(listed))
	placed := map[int]bool{}
	var walk func(items []int, indent string, root bool)
	walk = func(items []int, indent string, root bool) {
		if ranks != nil {
			sort.SliceStable(items, func(a, b int) bool { return rate(items[a]) > rate(items[b]) })
		}
		for n, i := range items {
			if placed[i] {
				continue
			}
			placed[i] = true
			branch, next := "", ""
			if !root {
				branch, next = indent+"├ ", indent+"│ "
				if n == len(items)-1 {
					branch, next = indent+"└ ", indent+"  "
				}
			}
			view, branches = append(view, i), append(branches, branch)
			walk(children[i], next, false)
		}
	}
	walk(children[top], "", true)
	// Only a damaged file has targets that lead to each other in a circle.
	for _, i := range listed {
		walk([]int{i}, "", true)
	}
	return view, branches
}

// sanTag marks a target that was found on a certificate.
func sanTag(r model.TargetResult) string {
	if r.DiscoveredVia == model.ViaSAN {
		return " SAN"
	}
	return ""
}

// foundVia says how a target was discovered, or "" when that is not recorded.
func foundVia(r model.TargetResult) string {
	switch r.DiscoveredVia {
	case model.ViaSAN:
		return "certificate SAN on " + r.DiscoveredFrom
	case model.ViaEnumeration:
		return "enumeration of " + r.DiscoveredFrom
	}
	return ""
}

// worstSeverities is the highest severity among each result's open findings,
// or "" when it has none above info.
func worstSeverities(out *model.Output) []string {
	by := hintsByHost(out)
	worst := make([]string, len(out.Results))
	for i, r := range out.Results {
		for _, h := range openHints(r, by[strings.ToLower(r.Target)]) {
			if sevRankList[h.SeverityHint] > sevRankList[worst[i]] {
				worst[i] = h.SeverityHint
			}
		}
	}
	return worst
}

// marker is the symbol before a target in the list. Its shape is the target's
// state and its colour the worst open finding.
func marker(r model.TargetResult, worst string) string {
	col := lipgloss.TerminalColor(colGood)
	if worst != "" {
		col = sevColor(worst)
	}
	symbol := "●"
	switch {
	case verify.OpenCount(r) > 0: // something here still needs checking
		symbol = "?"
	case !r.Connected:
		symbol = "○"
		if worst == "" {
			col = colMuted
		}
	}
	return lipgloss.NewStyle().Foreground(col).Render(symbol)
}

// legend explains the list markers.
func (m Model) legend() string {
	dot := func(col lipgloss.TerminalColor, label string) string {
		return lipgloss.NewStyle().Foreground(col).Render("●") + styleSubtle.Render(" "+label)
	}
	return xansi.Truncate(strings.Join([]string{
		dot(colBad, "critical/high"), dot(colWarn, "medium"), dot(colInfo, "low"), dot(colGood, "none"),
		styleSubtle.Render("? to verify (v)"), styleSubtle.Render("○ no open ports"),
	}, "  "), max(20, m.width-1), "…")
}

// listed returns the current view, recomputing it when the results changed
// since it was last stored.
func (m *Model) listed() []int {
	view, _ := m.rows()
	return view
}

// rows is listed with the tree branch of each row.
func (m *Model) rows() ([]int, []string) {
	if m.out != nil && m.viewOut == m.out && m.viewLen == len(m.out.Results) {
		return m.view, m.tree
	}
	return m.computeView()
}

// rebuildView stores a fresh view, keeping the selection on the same target
// when it is still listed.
func (m *Model) rebuildView() {
	keep := ""
	if r, ok := m.selected(); ok {
		keep = r.Target
	}
	m.rebuildViewOn(keep)
}

// rebuildViewOn is rebuildView with the selection put on the target keep. It is
// for callers that changed the results, after which the old cursor is useless.
func (m *Model) rebuildViewOn(keep string) {
	m.view, m.tree = m.computeView()
	m.viewOut, m.viewLen = m.out, 0
	m.cursor, m.worst = 0, nil
	if m.out == nil {
		return
	}
	m.worst = worstSeverities(m.out)
	m.viewLen = len(m.out.Results)
	for i, idx := range m.view {
		if m.out.Results[idx].Target == keep {
			m.cursor = i
			break
		}
	}
}

// matches reports whether a target matches a lower-case search string: by
// name, address, web server or open port.
func matches(r model.TargetResult, query string) bool {
	hay := []string{r.Target, r.IPAddress}
	if r.WebServer != nil {
		hay = append(hay, *r.WebServer)
	}
	for _, p := range r.Ports {
		if fmt.Sprint(p) == query {
			return true
		}
	}
	for _, h := range hay {
		if strings.Contains(strings.ToLower(h), query) {
			return true
		}
	}
	return false
}

// selected returns the target under the cursor.
func (m *Model) selected() (model.TargetResult, bool) {
	view := m.listed()
	if m.out == nil || m.cursor < 0 || m.cursor >= len(view) {
		return model.TargetResult{}, false
	}
	return m.out.Results[view[m.cursor]], true
}

// filterSummary describes the active filters for the header, or "".
func (m *Model) filterSummary() string {
	var parts []string
	if q := strings.TrimSpace(m.search.Value()); q != "" {
		parts = append(parts, "search “"+q+"”")
	}
	if l := m.hintFilterLabel(); l != "" {
		parts = append(parts, l)
	}
	if m.flagged {
		parts = append(parts, "flagged only")
	}
	if m.hideDown {
		parts = append(parts, "connected only")
	}
	if m.bySeverity {
		parts = append(parts, "sorted by severity")
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("showing %d of %d · %s", len(m.listed()), len(m.out.Results), strings.Join(parts, " · "))
}

func (m *Model) afterFilterChange() {
	m.rebuildView()
	m.resizeDetail()
	m.refreshDetail()
}

// updateSearch handles keys while the search box is open.
func (m Model) updateSearch(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		m.searching = false
		m.search.Blur()
	case "esc":
		m.searching = false
		m.search.Blur()
		m.search.SetValue("")
	default:
		var c tea.Cmd
		m.search, c = m.search.Update(msg)
		m.afterFilterChange()
		return m, c
	}
	m.afterFilterChange()
	return m, nil
}

// ---- sign-off picker ----

// picker is the popup that records a sign-off for the selected target.
type picker struct {
	target string
	cursor int
}

func (m *Model) openPicker() {
	r, ok := m.selected()
	if !ok {
		return
	}
	if len(verify.Items(r)) == 0 {
		m.status = styleSubtle.Render("nothing to verify on " + r.Target)
		return
	}
	m.picker = &picker{target: r.Target}
}

func (m Model) updatePicker(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	r, ok := m.selected()
	if !ok || r.Target != m.picker.target {
		m.picker = nil
		return m, nil
	}
	items := verify.Items(r)
	set := func(status string) {
		it := items[m.picker.cursor]
		if err := m.store.Set(r.Target, it, status); err != nil {
			m.status = styleBad.Render("sign-off not saved: " + err.Error())
		} else if status == "" {
			m.status = styleSubtle.Render(it.Label + " on " + r.Target + ": sign-off cleared")
		} else {
			m.status = styleGood.Render(it.Label + " on " + r.Target + ": marked " + status)
		}
		m.applyStore(r.Target)
	}
	switch msg.String() {
	case "up", "k":
		m.picker.cursor = max(0, m.picker.cursor-1)
	case "down", "j":
		m.picker.cursor = min(len(items)-1, m.picker.cursor+1)
	case "p":
		set(verify.Patched)
	case "x":
		set(verify.Vulnerable)
	case "a":
		set(verify.Accepted)
	case "u":
		set("")
	case "esc", "v", "enter", "q":
		m.picker = nil
		m.afterFilterChange()
	}
	return m, nil
}

// applyStore re-reads the sign-offs for one target into the shown results and
// into the copy that gets saved.
func (m *Model) applyStore(target string) {
	for _, out := range []*model.Output{m.out, m.raw} {
		if out == nil {
			continue
		}
		for i := range out.Results {
			if out.Results[i].Target == target {
				m.store.Apply(&out.Results[i])
			}
		}
	}
	m.refreshDetailKeepScroll()
}

func (m *Model) refreshDetailKeepScroll() {
	y := m.detail.YOffset
	m.refreshDetail()
	m.detail.SetYOffset(y)
}

func (m Model) renderPicker() string {
	r, _ := m.selected()
	var b strings.Builder
	b.WriteString(styleHeading.Render("Sign off: "+r.Target) + "\n")
	b.WriteString(styleSubtle.Render("Record what you found when you checked the server.") + "\n\n")
	for i, it := range verify.Items(r) {
		marker := "  "
		if i == m.picker.cursor {
			marker = styleSelected.Render("▌ ")
		}
		b.WriteString(marker + verifyPill(r, it) + "  " + it.Detail + "\n")
		if i == m.picker.cursor {
			for _, l := range strings.Split(xansi.Wordwrap(it.HowTo, 84, ""), "\n") {
				b.WriteString("    " + styleSubtle.Render(l) + "\n")
			}
		}
	}
	b.WriteString("\n" + styleHelp.Render("↑/↓ choose · p patched · x vulnerable · a accepted · u clear · esc close"))
	if p := m.store.Path(); p != "" {
		b.WriteString("\n" + styleSubtle.Render("Saved in "+p+"; kept for later scans while the finding is unchanged."))
	}
	return stylePane.BorderForeground(colAccent).Padding(1, 2).Width(depBoxWidth).Render(b.String())
}

// verifyPill is the badge for one item in its current state.
func verifyPill(r model.TargetResult, it verify.Item) string {
	label := strings.ToUpper(it.Label)
	switch verify.Status(r, it.Check) {
	case verify.Patched:
		return pill("✓ "+label+" PATCHED", colGood)
	case verify.Accepted:
		return pill(label+" ACCEPTED", colMuted)
	case verify.Vulnerable:
		return pill("✗ "+label+" VULNERABLE", colBad)
	}
	return pill("? VERIFY "+label, colWarn)
}

// verifyColor is the card border colour for a target's items: red only when
// something was confirmed vulnerable, amber while anything is unverified.
func verifyColor(r model.TargetResult, fallback lipgloss.TerminalColor) lipgloss.TerminalColor {
	col := fallback
	for _, it := range verify.Items(r) {
		switch verify.Status(r, it.Check) {
		case verify.Vulnerable:
			return colBad
		case "":
			col = colWarn
		}
	}
	return col
}

// signOffLines words the recorded sign-offs for the detail tabs.
func signOffLines(r model.TargetResult) []string {
	var out []string
	for _, it := range verify.Items(r) {
		for _, v := range r.Verification {
			if v.Check != it.Check {
				continue
			}
			style := styleGood
			switch v.Status {
			case verify.Vulnerable:
				style = styleBad
			case verify.Accepted:
				style = styleSubtle
			}
			out = append(out, style.Render(it.Label+": "+v.Status)+styleSubtle.Render(" (signed off "+v.Date+")"))
		}
	}
	return out
}

// ---- worklist tab and export ----

func renderWorklist(out *model.Output, current string, width int) string {
	rows := verify.Worklist(out)
	var b strings.Builder
	b.WriteString(styleHeading.Render("Verification worklist") + styleSubtle.Render("  all targets") + "\n")
	if len(rows) == 0 {
		b.WriteString("\n" + styleSubtle.Render("Nothing needs checking on a server.") + "\n")
		b.WriteString(styleSubtle.Render("Items appear here when a scan finds a PHP, Node.js or IIS result it cannot confirm.") + "\n")
		return b.String()
	}
	open := 0
	for _, r := range rows {
		if r.Open() {
			open++
		}
	}
	b.WriteString(styleSubtle.Render(fmt.Sprintf("%d to verify · %d signed off · v sign off the selected target · e export", open, len(rows)-open)) + "\n")
	wrap := max(30, width-6)
	section := func(title string, want bool) {
		first := true
		for _, row := range rows {
			if row.Open() != want {
				continue
			}
			if first {
				b.WriteString("\n" + styleHeading.Render(title) + "\n")
				first = false
			}
			mark := "  "
			if row.Target == current {
				mark = styleSelected.Render("▌ ")
			}
			state := styleWarn.Render("to verify")
			switch row.Status {
			case verify.Vulnerable:
				state = styleBad.Render("confirmed vulnerable " + row.Date)
			case verify.Patched:
				state = styleGood.Render("patched " + row.Date)
			case verify.Accepted:
				state = styleSubtle.Render("accepted " + row.Date)
			}
			b.WriteString(mark + styleAccent.Render(row.Target) + "  " + row.Item.Label + "  " + state + "\n")
			if want {
				for _, l := range strings.Split(xansi.Wordwrap(row.Item.Detail+". "+row.Item.HowTo, wrap, ""), "\n") {
					b.WriteString("    " + styleSubtle.Render(l) + "\n")
				}
			}
		}
	}
	section("To verify", true)
	section("Signed off", false)
	return b.String()
}

// exportWorklist writes the worklist as Markdown and CSV next to the results.
func (m *Model) exportWorklist() {
	src := m.raw
	if src == nil {
		src = m.out
	}
	rows := verify.Worklist(src)
	if len(rows) == 0 {
		m.status = styleSubtle.Render("worklist is empty; nothing exported")
		return
	}
	dir := m.cfg.OutDir
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.status = styleBad.Render("export failed: " + err.Error())
		return
	}
	title := src.Domain
	if title == "" {
		title = strings.Join(src.Domains, ", ")
	}
	base := filepath.Join(dir, "ctz-worklist")
	files := []struct {
		ext  string
		data []byte
	}{{".md", verify.Markdown(rows, title)}, {".csv", verify.CSV(rows)}}
	for _, f := range files {
		err := os.WriteFile(base+f.ext, f.data, 0o600)
		if err == nil {
			err = os.Chmod(base+f.ext, 0o600) // WriteFile keeps an existing file's mode
		}
		if err != nil {
			m.status = styleBad.Render("export failed: " + err.Error())
			return
		}
	}
	m.status = styleGood.Render(fmt.Sprintf("worklist exported: %s.md and %s.csv (%d items)", base, base, len(rows)))
}

// ---- opening saved results ----

// showOutput puts a finished result set on screen.
func (m *Model) showOutput(raw *model.Output) {
	m.raw = raw
	m.out = sanitize.Deep(raw)
	m.store.ApplyAll(m.out)
	m.store.ApplyAll(m.raw)
	m.live, m.browse = false, false
	m.phase, m.cursor, m.tab = phaseResults, 0, 0
	m.view, m.hintFilter = nil, nil
	m.rebuildView()
	m.resizeDetail()
	m.refreshDetail()
}

// openSaved loads a results file and shows it, or reports why it could not.
func (m *Model) openSaved(path string) error {
	out, err := report.Load(path)
	if err != nil {
		return err
	}
	m.showOutput(out)
	m.cfg.OutDir = filepath.Dir(path)
	m.openPath, m.unsaved = path, false
	m.status = styleSubtle.Render("opened " + sanitize.Text(path))
	return nil
}

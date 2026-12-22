// Package tui implements the interactive terminal UI.
package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	xansi "github.com/charmbracelet/x/ansi"

	"ctz/internal/checkpoint"
	"ctz/internal/config"
	"ctz/internal/install"
	"ctz/internal/model"
	"ctz/internal/report"
	"ctz/internal/runner"
	"ctz/internal/sanitize"
	"ctz/internal/verify"
)

type phase int

const (
	phaseForm phase = iota
	phaseRunning
	phaseResults
)

type (
	eventMsg runner.Event
	doneMsg  struct {
		out *model.Output // sanitized for display
		raw *model.Output // as collected; this is what gets saved
		err error
		// finish deletes the scan's checkpoint; kept is where the checkpoint
		// of a failed scan was left ("" when there is none).
		finish func() error
		kept   string
	}
)

const maxLog = 200

// Model is the root bubbletea model.
type Model struct {
	phase         phase
	width, height int
	listDelta     int // user adjustment of the target list width, via [ and ]

	form *form
	cfg  config.Config

	// running
	spin     spinner.Model
	bar      progress.Model
	log      []string
	index    int
	total    int
	finished int // targets whose scan has ended
	// enumerating is true while later zones may still add targets, so total
	// is a lower bound.
	enumerating bool
	restored    int     // finished targets that came from a checkpoint
	initCmd     tea.Cmd // starts a scan as the program opens (ctz tui --resume)
	// Per-zone progress, for the overall bar and the current-zone bar.
	overall   progress.Model
	zones     int                  // how many zones the scan covers; 0 until known
	zoneOrder []string             // zones whose enumeration has finished, in order
	zoneTotal map[string]int       // targets each of those zones added
	zoneDone  map[string]int       // and how many of them have finished
	started   time.Time            // when the scan was started
	firstAt   time.Time            // when the first target started; zero until then
	took      time.Duration        // how long the last finished scan ran
	now       func() time.Time     // clock; replaced in tests
	active    []string             // targets being scanned now, oldest first
	stages    map[string]stageInfo // progress of each active target
	events    chan tea.Msg
	cancel    context.CancelFunc
	startMsg  string

	// results
	out    *model.Output
	raw    *model.Output // unsanitized copy of out, for saving
	browse bool          // reviewing finished targets while the scan is still running
	live   bool          // out holds an unfinished scan (running, cancelled or failed)
	cursor int           // index into view
	tab    int
	// view lists the targets shown, as indexes into out.Results, after the
	// search, filters and sort order are applied.
	view       []int
	tree       []string      // the branch drawn before each row of view
	viewOut    *model.Output // the results view was computed from
	viewLen    int           // and how many targets they held then
	worst      []string      // worst open severity of each result then, "" for none
	search     textinput.Model
	searching  bool // the search box has the keyboard
	flagged    bool // list only targets with a high finding or an open item
	hideDown   bool // hide targets that did not resolve or have no open ports
	bySeverity bool // order by worst finding instead of by name
	store      *verify.Store
	picker     *picker          // sign-off popup, when open
	hintFilter map[hintKey]bool // list only targets with these kinds of finding; empty for all
	priorities *priorities      // findings summary and filter popup, when open
	browser    *browser         // saved scans popup, when open
	resume     *resumePrompt    // unfinished scan popup, when open
	openPath   string           // the file the results on screen were opened from or saved to; "" for none
	unsaved    bool             // the finished scan on screen was never written out
	detail     viewport.Model
	status     string

	// dependency popup
	deps     []config.Dependency
	showDeps bool
}

var tabNames = []string{"Summary", "Overview", "TLS", "HTTP", "Hints", "Worklist"}

// stageInfo is how far the scan of one target has got.
type stageInfo struct {
	stage   string
	partial *model.TargetResult
}

// New returns the initial model, with sign-offs kept in the user's
// configuration directory.
func New() Model { return newModel(verify.DefaultPath()) }

// newModel returns the initial model with sign-offs stored at storePath
// ("" keeps them in memory only).
func newModel(storePath string) Model {
	sp := spinner.New(spinner.WithSpinner(spinner.Dot))
	sp.Style = styleAccent
	search := textinput.New()
	search.Prompt = "/"
	search.Placeholder = "name, address, web server or port"
	search.CharLimit = 80
	store, storeErr := verify.OpenStore(storePath)
	m := Model{
		form: newForm(), spin: sp, bar: progress.New(progress.WithDefaultGradient()),
		overall: progress.New(progress.WithDefaultGradient()),
		detail:  viewport.New(60, 20), width: 100, height: 30, search: search, store: store,
		now: time.Now, zoneTotal: map[string]int{}, zoneDone: map[string]int{},
	}
	if storeErr != nil {
		m.form.err = "sign-offs not loaded from " + storePath + ": " + storeErr.Error()
	}
	m.refreshDeps()
	// Warn immediately when a tool every scan needs is missing.
	req, _ := depCounts(m.deps)
	m.showDeps = len(req) > 0
	return m
}

// refreshDeps recomputes tool availability for the currently selected options.
func (m *Model) refreshDeps() {
	cfg := m.form.lenientConfig()
	m.deps = cfg.DependencyReport(exec.LookPath)
}

// Run starts the TUI. A non-empty open is a saved results file to show
// instead of the scan form.
func Run(open string) error {
	m := New()
	if open != "" {
		if err := m.openSaved(open); err != nil {
			return err
		}
		m.showDeps = false
	}
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

// Resume opens the TUI already running the unfinished scan whose checkpoint
// is in outDir, with the options that scan was started with. domain or
// domainsFile, when given, name the zones: a checkpoint written by an earlier
// ctz does not record them. concurrency 0 means the TUI's default.
func Resume(outDir, domain, domainsFile string, concurrency int) error {
	form := config.Default()
	form.Resume, form.OutJSON, form.OutDir = true, true, outDir
	form.Domain, form.DomainsFile = domain, domainsFile
	form.Concurrency = tuiConcurrency
	if concurrency > 0 {
		form.Concurrency = concurrency
	}
	saved, complete, ok, err := runner.SavedConfig(outDir)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("nothing to resume: no checkpoint at %s (add --outdir if the scan saved its results elsewhere)", checkpoint.Path(outDir))
	}
	if complete && domain == "" && domainsFile == "" {
		form.Domain, form.DomainsFile = saved.Domain, saved.DomainsFile
	}
	cfg, _ := resumeConfig(form)
	if complete && (domain != "" || domainsFile != "") {
		cfg.Domain, cfg.DomainsFile = domain, domainsFile
	}
	if cfg.Domain == "" && cfg.DomainsFile == "" {
		return fmt.Errorf("the checkpoint at %s was made by an earlier ctz and does not record its zones file: add --domains-file", checkpoint.Path(outDir))
	}
	cfg.ApplyImplied()
	if err := cfg.Validate(); err != nil {
		return err
	}
	m := New()
	m.showDeps = false
	m, m.initCmd = m.startScan(cfg)
	if m.phase != phaseRunning { // a required tool is missing
		return errors.New(m.form.err)
	}
	_, err = tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd { return tea.Batch(textinputBlink(), m.initCmd) }

// resumeConfig makes a resumed scan use the options of the scan it continues.
// With Resume on and a checkpoint in the output directory, the options the
// checkpoint records replace the form's, whichever of the TUI or the command
// line started that scan; note says so. The form still supplies what a
// checkpoint never holds or what may change between runs: the output
// directory, the ipinfo key, concurrency and rate delay.
func resumeConfig(form config.Config) (cfg config.Config, note string) {
	if !form.Resume {
		return form, ""
	}
	saved, complete, ok, err := runner.SavedConfig(form.OutDir)
	if err != nil || !ok {
		return form, "" // nothing to resume, or unreadable: the run reports it
	}
	cfg = saved
	cfg.Resume, cfg.Restart = true, false
	cfg.OutDir, cfg.IPInfoKey, cfg.Concurrency, cfg.RateDelay = form.OutDir, form.IPInfoKey, form.Concurrency, form.RateDelay
	note = "Resuming an unfinished scan with the options it was started with, not the form's."
	if !complete {
		// An earlier ctz recorded only the options that shape a result.
		cfg.Domain, cfg.DomainsFile = form.Domain, form.DomainsFile
		cfg.Nuclei, cfg.NucleiSeverities, cfg.NucleiTemplates, cfg.NucleiHeadless = form.Nuclei, form.NucleiSeverities, form.NucleiTemplates, form.NucleiHeadless
		cfg.Zap, cfg.ZapImage, cfg.ZapSpiderMinutes, cfg.ZapTimeoutMinutes, cfg.ZapMaxEndpoints = form.Zap, form.ZapImage, form.ZapSpiderMinutes, form.ZapTimeoutMinutes, form.ZapMaxEndpoints
		cfg.Whois, cfg.EnumerateFirst, cfg.OutJSON = form.Whois, form.EnumerateFirst, form.OutJSON
		note = "Resuming an unfinished scan with the scan options it was started with; zones, nuclei, ZAP and whois come from the form."
	}
	return cfg, note
}

func (m Model) startScan(cfg config.Config) (Model, tea.Cmd) {
	m.refreshDeps()
	if req, _ := depCounts(m.deps); len(req) > 0 {
		m.form.err = "missing dependencies: " + strings.Join(req, ", ")
		m.showDeps = true
		return m, nil
	}
	cfg, note := resumeConfig(cfg)
	m.cfg = cfg
	m.phase = phaseRunning
	m.log, m.index, m.total, m.finished, m.status = nil, 0, 0, 0, ""
	if note != "" {
		m.log = append(m.log, styleWarn.Render("[!]")+" "+note)
	}
	m.restored = 0
	m.active, m.stages, m.enumerating = nil, map[string]stageInfo{}, true
	m.started, m.firstAt, m.took = m.now(), time.Time{}, 0
	m.zones, m.zoneOrder, m.zoneTotal, m.zoneDone = 0, nil, map[string]int{}, map[string]int{}
	barReset := tea.Batch(m.bar.SetPercent(0), m.overall.SetPercent(0))
	m.out, m.raw, m.browse, m.live = nil, nil, false, false
	m.view, m.cursor, m.picker, m.searching = nil, 0, nil, false
	m.hintFilter, m.priorities, m.browser, m.openPath, m.unsaved = nil, nil, nil, "", false
	m.events = make(chan tea.Msg, 256)
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	ch := m.events
	go func() {
		// Event text and results come from scanned hosts; strip terminal control
		// sequences before anything is drawn.
		r := runner.New(cfg, func(e runner.Event) { ch <- eventMsg(sanitize.Deep(e)) })
		out, err := r.Run(ctx)
		kept := ""
		if err != nil {
			if _, serr := os.Stat(r.CheckpointPath()); serr == nil {
				kept = r.CheckpointPath()
			}
		}
		ch <- doneMsg{out: sanitize.Deep(out), raw: out, err: err, finish: r.FinishCheckpoint, kept: kept}
	}()
	return m, tea.Batch(m.spin.Tick, waitForEvent(ch), barReset, tea.SetWindowTitle("ctz · scanning"))
}

func waitForEvent(ch chan tea.Msg) tea.Cmd {
	return func() tea.Msg { return <-ch }
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case filesMsg:
		m.filesListed(msg)
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.form.height = msg.Height
		m.bar.Width = max(10, min(60, msg.Width-10))
		m.overall.Width = m.bar.Width
		m.resizeDetail()
		m.refreshDetail()
		return m, nil
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.cancel != nil {
				m.cancel()
			}
			return m, tea.Quit
		}
		if m.showDeps {
			switch msg.String() {
			case "esc", "d", "ctrl+d", "enter", "q":
				m.showDeps = false
			}
			return m, nil
		}
		if m.resume != nil {
			return m.updateResumePrompt(msg)
		}
		if m.picker != nil {
			return m.updatePicker(msg)
		}
		if m.browser != nil {
			return m.updateBrowser(msg)
		}
		if m.priorities != nil {
			return m.updatePriorities(msg)
		}
		if m.searching {
			return m.updateSearch(msg)
		}
		if msg.String() == "ctrl+d" || (m.phase == phaseResults && msg.String() == "d") {
			m.refreshDeps()
			m.showDeps = true
			return m, nil
		}
	}
	switch m.phase {
	case phaseForm:
		return m.updateForm(msg)
	case phaseRunning:
		return m.updateRunning(msg)
	default:
		return m.updateResults(msg)
	}
}

func (m Model) updateForm(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "esc":
			return m, tea.Quit
		case "ctrl+o":
			if m.out != nil {
				m.phase, m.cursor = phaseResults, 0
				m.rebuildView()
				m.resizeDetail()
				m.refreshDetail()
				return m, nil
			}
			// Nothing on screen yet this session: choose a saved scan.
			return m, m.openBrowser(m.scanDirs()...)
		}
	}
	run, cmd := m.form.update(msg)
	if _, isKey := msg.(tea.KeyMsg); isKey {
		m.refreshDeps()
	}
	if run {
		cfg, err := m.form.config()
		if err != nil {
			m.form.err = err.Error()
			return m, cmd
		}
		m.form.err = ""
		return m.requestScan(cfg)
	}
	return m, cmd
}

func (m Model) updateRunning(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case spinner.TickMsg:
		var c tea.Cmd
		m.spin, c = m.spin.Update(msg)
		return m, c
	case progress.FrameMsg: // one step of the bar's animation
		// Each bar acts only on its own frames.
		pm, c1 := m.bar.Update(msg)
		m.bar = pm.(progress.Model)
		pm, c2 := m.overall.Update(msg)
		m.overall = pm.(progress.Model)
		return m, tea.Batch(c1, c2)
	case tea.KeyMsg:
		if m.browse {
			switch msg.String() {
			case "tab", "esc":
				m.browse = false
			default:
				m.navigate(msg)
			}
			return m, nil
		}
		switch msg.String() {
		case "esc":
			m.cancel()
			m.phase = phaseForm
			m.form.err = "scan cancelled; ctrl+o reviews its finished targets"
			if m.cfg.Resume || m.cfg.OutJSON {
				m.form.err += " · " + checkpointHint
			}
			return m, nil
		case "tab":
			if m.out != nil && len(m.out.Results) > 0 {
				m.browse = true
				m.rebuildView()
				m.resizeDetail()
				m.refreshDetail()
			}
		}
		return m, nil
	case eventMsg:
		if msg.Done != nil {
			if m.out == nil {
				m.out = &model.Output{}
				m.live = true
			}
			sel, _ := m.selected() // before the results change under the cursor
			m.store.Apply(msg.Done)
			m.out.Results = append(m.out.Results, *msg.Done)
			// Targets finish in any order when several are scanned at once.
			sort.SliceStable(m.out.Results, func(i, j int) bool { return m.out.Results[i].Target < m.out.Results[j].Target })
			m.out.PrioritizationHint = msg.Hints
			m.rebuildViewOn(sel.Target)
			if m.browse {
				m.resizeDetail()
				m.refreshDetailKeepScroll() // keep the viewport where the user is reading
			}
			return m, waitForEvent(m.events)
		}
		if msg.Finished {
			m.finished++
			if msg.Restored { // taken from the checkpoint, not scanned now
				m.restored++
			}
			delete(m.stages, msg.Target)
			for i, t := range m.active {
				if t == msg.Target {
					m.active = append(m.active[:i:i], m.active[i+1:]...)
					break
				}
			}
			if msg.Zone != "" {
				m.zoneDone[msg.Zone]++
			}
			// Glide the bars to their new positions and show progress in the
			// terminal's title, so it can be watched from another tab.
			return m, tea.Batch(waitForEvent(m.events), m.setBars(),
				tea.SetWindowTitle(fmt.Sprintf("ctz %d/%d", m.finished, m.total)))
		}
		if msg.Zones > 0 && !msg.ZoneReady { // sent first: how many zones the run covers
			m.zones = msg.Zones
			return m, waitForEvent(m.events)
		}
		if msg.ZoneReady { // a zone's enumeration ended; its size is now known
			if _, known := m.zoneTotal[msg.Zone]; !known {
				m.zoneOrder = append(m.zoneOrder, msg.Zone)
			}
			m.zones, m.zoneTotal[msg.Zone] = msg.Zones, msg.ZoneTargets
			return m, tea.Batch(waitForEvent(m.events), m.setBars())
		}
		if msg.Queued > 0 { // a zone's targets were released for scanning
			m.total, m.enumerating = max(m.total, msg.Queued), msg.Enumerating
			return m, tea.Batch(waitForEvent(m.events), m.setBars())
		}
		if msg.Total > 0 {
			if m.firstAt.IsZero() {
				m.firstAt = m.now()
			}
			m.index, m.total = max(m.index, msg.Index), max(m.total, msg.Total)
			m.active = append(m.active, msg.Target)
			m.stages[msg.Target] = stageInfo{}
		}
		if msg.Stage != "" {
			if _, ok := m.stages[msg.Target]; ok {
				m.stages[msg.Target] = stageInfo{stage: msg.Stage, partial: msg.Partial}
			}
			return m, waitForEvent(m.events)
		}
		prefix := styleGood.Render("[+]")
		if msg.Level == runner.Warn {
			prefix = styleBad.Render("[!]")
		}
		m.log = append(m.log, prefix+" "+msg.Msg)
		if len(m.log) > maxLog {
			m.log = m.log[len(m.log)-maxLog:]
		}
		return m, waitForEvent(m.events)
	case doneMsg:
		m.cancel()
		if msg.err != nil {
			m.phase = phaseForm
			m.form.err = "scan failed: " + msg.err.Error()
			if msg.kept != "" {
				m.form.err += " · finished targets are kept in " + msg.kept + "; " + checkpointHint
			}
			return m, nil
		}
		m.out, m.raw, m.live, m.browse = msg.out, msg.raw, false, false
		m.store.ApplyAll(m.out)
		m.store.ApplyAll(m.raw)
		m.phase, m.cursor, m.tab = phaseResults, 0, 0
		m.view = nil
		m.rebuildView()
		m.resizeDetail()
		m.refreshDetail()
		m.took = m.now().Sub(m.started)
		m.status = ""
		saved := true
		m.unsaved = true
		if m.cfg.OutJSON {
			saved = m.save()
		}
		// Keep the checkpoint if the results could not be written.
		if saved && msg.finish != nil {
			if err := msg.finish(); err != nil {
				m.status += styleBad.Render("  checkpoint not removed: " + err.Error())
			}
		}
		m.status = strings.TrimSpace(styleGood.Render("scan finished in "+clock(m.took)) + "  " + m.status)
		return m, tea.SetWindowTitle(fmt.Sprintf("ctz · done · %d targets", len(m.out.Results)))
	}
	return m, nil
}

func (m *Model) save() bool {
	out := m.raw
	if out == nil {
		out = m.out
	}
	// Results that already have a file go back to it: an opened scan never
	// replaces another, and saving again after a sign-off makes no second copy.
	path := m.openPath
	var err error
	if path != "" {
		err = report.SaveAs(out, path)
	} else {
		path, err = report.Save(out, m.cfg.OutDir)
	}
	if err != nil {
		m.status = styleBad.Render("save failed: " + err.Error())
		return false
	}
	m.openPath, m.unsaved = path, false
	m.status = styleGood.Render("JSON saved to " + sanitize.Text(path))
	return true
}

func (m Model) updateResults(msg tea.Msg) (tea.Model, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		var c tea.Cmd
		m.detail, c = m.detail.Update(msg)
		return m, c
	}
	switch k.String() {
	case "q", "esc":
		return m, tea.Quit
	case "n":
		m.phase = phaseForm
		return m, nil
	case "ctrl+o":
		return m, m.openBrowser(m.scanDirs()...)
	case "s":
		if m.live {
			m.status = styleWarn.Render("scan did not finish; nothing to save")
		} else {
			m.save()
		}
		return m, nil
	}
	c := m.navigate(msg)
	return m, c
}

// navigate handles target selection, tab switching and scrolling shared by
// the results screen and the browse view of a running scan.
func (m *Model) navigate(msg tea.Msg) tea.Cmd {
	k, ok := msg.(tea.KeyMsg)
	if !ok || m.out == nil {
		return nil
	}
	n := len(m.listed())
	switch k.String() {
	case "/":
		m.searching = true
		m.resizeDetail() // the search box takes a row
		m.refreshDetailKeepScroll()
		return m.search.Focus()
	case "f":
		m.flagged = !m.flagged
		m.afterFilterChange()
	case "c":
		m.hideDown = !m.hideDown
		m.afterFilterChange()
	case "o":
		m.bySeverity = !m.bySeverity
		m.afterFilterChange()
	case "p":
		m.priorities = &priorities{}
	case "v":
		m.openPicker()
	case "e":
		m.exportWorklist()
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
			m.refreshDetail()
		}
	case "down", "j":
		if m.cursor < n-1 {
			m.cursor++
			m.refreshDetail()
		}
	case "tab", "right", "l":
		m.tab = (m.tab + 1) % len(tabNames)
		m.refreshDetail()
	case "shift+tab", "left", "h":
		m.tab = (m.tab + len(tabNames) - 1) % len(tabNames)
		m.refreshDetail()
	case "pgdown", "pgup":
		// Scroll the detail pane while it has more to show. When the whole
		// detail already fits, page through the target list instead, so the
		// keys always do something visible.
		if m.detailScrolls() {
			var c tea.Cmd
			m.detail, c = m.detail.Update(msg)
			return c
		}
		step := m.listRows()
		if k.String() == "pgup" {
			step = -step
		}
		if to := min(max(m.cursor+step, 0), n-1); to != m.cursor {
			m.cursor = to
			m.refreshDetail()
		}
	case "1", "2", "3", "4", "5", "6":
		m.tab = int(k.String()[0] - '1')
		m.refreshDetail()
	case "[", "]":
		before := m.listWidth()
		step := listStep
		if k.String() == "[" {
			step = -listStep
		}
		m.listDelta += step
		if m.listWidth() == before { // at a limit; don't wind the delta up
			m.listDelta -= step
		}
		m.resizeDetail()
		m.refreshDetail()
	default:
		var c tea.Cmd
		m.detail, c = m.detail.Update(msg)
		return c
	}
	return nil
}

// detailScrolls reports whether the detail pane holds more lines than it shows.
func (m *Model) detailScrolls() bool {
	return m.detail.TotalLineCount() > m.detail.Height
}

// listRows is how many targets the list pane shows at once.
func (m *Model) listRows() int { return max(3, m.height-9-m.extraRows()) }

// extraRows is how many rows the search box takes below the panes.
func (m *Model) extraRows() int {
	if m.searching {
		return 1
	}
	return 0
}

// helpLine renders key help clipped to the terminal width, so a narrow
// terminal cannot wrap it and push the panes off screen.
func (m Model) helpLine(s string) string {
	return styleHelp.Render(xansi.Truncate(s, max(20, m.width-1), "…"))
}

// listStep is how many columns [ and ] move the list/detail divider.
const listStep = 4

func (m *Model) listWidth() int {
	w := 28
	if m.out != nil {
		view, tree := m.rows()
		for i, idx := range view {
			r := m.out.Results[idx]
			w = max(w, len(r.Target)+xansi.StringWidth(tree[i])+len(sanTag(r))+5)
		}
	}
	w = min(w, max(20, m.width/3)) + m.listDelta
	return max(14, min(w, m.width-40))
}

func (m *Model) resizeDetail() {
	// The pane pads one column each side; the viewport fills what is inside.
	m.detail.Width = max(20, m.width-m.listWidth()-8) - 2
	m.detail.Height = max(5, m.height-10-m.extraRows())
}

func (m *Model) refreshDetail() {
	if m.out == nil || len(m.out.Results) == 0 {
		m.detail.SetContent("No targets.")
		return
	}
	r, ok := m.selected()
	if !ok {
		if m.tab == len(tabNames)-1 { // the worklist covers every target
			m.detail.SetContent(renderWorklist(m.out, "", m.detail.Width))
		} else {
			m.detail.SetContent(styleSubtle.Render("No targets match. Press / to change the search, or p, f and c to change the filters."))
		}
		m.detail.GotoTop()
		return
	}
	m.detail.SetContent(renderDetail(m.out, r, m.tab, m.detail.Width, m.hintFilter))
	m.detail.GotoTop()
}

// View implements tea.Model.
func (m Model) View() string {
	if m.showDeps {
		return placeCentered(m.width, m.height, renderDeps(m.deps, install.DetectLocal()))
	}
	if m.resume != nil {
		return placeCentered(m.width, m.height, m.renderResumePrompt())
	}
	if m.picker != nil {
		return placeCentered(m.width, m.height, m.renderPicker())
	}
	if m.browser != nil {
		return placeCentered(m.width, m.height, m.renderBrowser())
	}
	if m.priorities != nil {
		return placeCentered(m.width, m.height, m.renderPriorities())
	}
	title := styleTitle.Render("ctz") + " " + styleSubtle.Render("connectivity test zone")
	switch m.phase {
	case phaseForm:
		warn := depWarning(m.deps)
		if warn != "" {
			warn += "\n"
		}
		return title + "\n" + styleFrame.Render(strings.TrimRight(m.form.view(m.width), "\n")) + "\n" + warn +
			styleHelp.Render("↑/↓ move · space/enter toggle · ctrl+a all options · ctrl+r run · ctrl+d dependencies"+m.reviewHint()+" · esc quit")
	case phaseRunning:
		return m.viewRunning(title)
	}
	return m.viewResults(title)
}

func (m Model) viewRunning(title string) string {
	if m.browse && m.out != nil && len(m.out.Results) > 0 {
		hdr := fmt.Sprintf("%s  %s", title, styleSubtle.Render(fmt.Sprintf("scan running · %d/%d targets finished", len(m.out.Results), m.total)))
		return hdr + "\n\n" + m.resultsBody() + "\n" +
			m.searchLine() + m.legend() + "\n" + m.helpLine("tab/esc back to live scan · ↑/↓ target · ←/→ tab · pgup/pgdn scroll · p priorities · / search · f flagged · c connected · o sort · v sign off")
	}
	var b strings.Builder
	b.WriteString(title + "\n\n")
	status := "Enumerating targets…"
	if m.total > 0 {
		total := fmt.Sprint(m.total)
		if m.enumerating {
			total += "+" // later zones may add more
		}
		switch len(m.active) {
		case 0:
			status = fmt.Sprintf("Finishing up (%d/%s targets done)", m.finished, total)
			if m.enumerating {
				status = fmt.Sprintf("Enumerating the next zone (%d/%s targets done)", m.finished, total)
			}
		case 1:
			status = fmt.Sprintf("Testing %s (%d/%s done)", m.active[0], m.finished, total)
		default:
			status = fmt.Sprintf("Testing %d targets at once (%d/%s done)", len(m.active), m.finished, total)
		}
	}
	if m.out != nil && len(m.out.Results) > 0 {
		status += "  " + styleAccent.Render(fmt.Sprintf("· press tab to review %d finished", len(m.out.Results)))
	}
	b.WriteString(m.spin.View() + " " + status + styleSubtle.Render("  "+m.timing()) + "\n\n")
	// The bars are animated; their targets are set as targets finish.
	room := max(3, m.height-9)
	if m.zones > 1 {
		zone, done, total := m.currentZone()
		detail := fmt.Sprintf("%d/%d targets", done, total)
		switch {
		case zone == "" && len(m.zoneOrder) == 0:
			zone, detail = "first zone", "enumerating"
		case zone == "" && m.enumerating:
			zone, detail = "next zone", "enumerating"
		case zone == "":
			zone, detail = "all zones", "done"
		}
		label := func(s string) string { return styleSubtle.Render(fmt.Sprintf("%-8s", s)) }
		b.WriteString(xansi.Truncate(label("Overall")+m.overall.View()+styleSubtle.Render(fmt.Sprintf("  %d of %d zones done", m.zonesDone(), m.zones)), max(20, m.width-1), "…") + "\n")
		b.WriteString(xansi.Truncate(label("Zone")+m.bar.View()+styleSubtle.Render("  "+zone+" · "+detail), max(20, m.width-1), "…") + "\n\n")
		room-- // the second bar takes a row
	} else {
		b.WriteString(m.bar.View() + "\n\n")
	}
	lines := m.log
	if len(lines) > room {
		lines = lines[len(lines)-room:]
	}
	if m.width < 100 {
		b.WriteString(stylePane.Width(max(20, m.width-4)).Render(strings.Join(lines, "\n")))
	} else {
		lw := (m.width - 8) * 2 / 5
		rw := m.width - 8 - lw
		left := stylePane.Width(lw).Height(room).Render(clipLines(lines, lw-2))
		right := stylePane.Width(rw).Height(room).Render(m.renderProgress(rw, room))
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, left, " ", right))
	}
	help := "esc cancel · ctrl+c quit"
	if m.out != nil && len(m.out.Results) > 0 {
		help = fmt.Sprintf("tab review %d finished · ", len(m.out.Results)) + help
	}
	b.WriteString("\n" + styleHelp.Render(help))
	return b.String()
}

// zoneFraction is how far one enumerated zone has got, from 0 to 1. A zone
// that added no targets of its own is complete.
func (m Model) zoneFraction(zone string) float64 {
	total := m.zoneTotal[zone]
	if total == 0 {
		return 1
	}
	return min(1, float64(m.zoneDone[zone])/float64(total))
}

// zonesDone counts the zones whose targets have all finished.
func (m Model) zonesDone() int {
	n := 0
	for _, z := range m.zoneOrder {
		if m.zoneFraction(z) >= 1 {
			n++
		}
	}
	return n
}

// currentZone is the earliest zone that still has targets to finish, with its
// counts; zone is "" when every enumerated zone is done.
func (m Model) currentZone() (zone string, done, total int) {
	for _, z := range m.zoneOrder {
		if m.zoneFraction(z) < 1 {
			return z, m.zoneDone[z], m.zoneTotal[z]
		}
	}
	return "", 0, 0
}

// setBars moves both bars to where the scan is now. Overall progress gives
// every zone an equal share, so its scale is fixed from the start even though
// the number of targets is not known until each zone has been enumerated; a
// zone not yet enumerated counts as not started. With a single zone, or when
// zone details are not available, the one bar shows targets finished.
func (m *Model) setBars() tea.Cmd {
	if m.zones <= 1 {
		return m.bar.SetPercent(float64(m.finished) / float64(max(1, m.total)))
	}
	sum := 0.0
	for _, z := range m.zoneOrder {
		sum += m.zoneFraction(z)
	}
	cur := 0.0
	if zone, _, _ := m.currentZone(); zone != "" {
		cur = m.zoneFraction(zone)
	} else if !m.enumerating {
		cur = 1
	}
	return tea.Batch(m.overall.SetPercent(sum/float64(m.zones)), m.bar.SetPercent(cur))
}

// clock formats a duration as 45s, 3m05s or 1h02m.
func clock(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

// timing is the elapsed time of the running scan and, once at least one target
// has finished, an estimate of the time left for the remaining targets. The
// estimate is the average pace so far, so it already reflects concurrency.
func (m Model) timing() string {
	now := m.now()
	out := "elapsed " + clock(now.Sub(m.started))
	if m.enumerating && m.total > 0 {
		return out + " · more targets may be added" // no honest estimate yet
	}
	// Targets restored from a checkpoint took no time, so they say nothing
	// about how long the rest will take.
	scanned := m.finished - m.restored
	if scanned <= 0 || m.finished >= m.total || m.firstAt.IsZero() {
		return out
	}
	left := now.Sub(m.firstAt) / time.Duration(scanned) * time.Duration(m.total-m.finished)
	switch {
	case left < time.Minute:
		return out + " · under a minute left"
	case left < time.Hour:
		return out + fmt.Sprintf(" · about %d min left", int(left.Round(time.Minute).Minutes()))
	}
	return out + " · about " + clock(left.Round(time.Minute)) + " left"
}

// clipLines truncates each line to width so long messages don't wrap and
// break the pane layout.
func clipLines(lines []string, width int) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = xansi.Truncate(l, width, "…")
	}
	return strings.Join(out, "\n")
}

// renderProgress renders the right-hand pane: the stage checklist for the
// target in progress followed by what has been learned about it so far.
func (m Model) renderProgress(width, height int) string {
	if len(m.active) == 0 {
		if m.total > 0 && m.enumerating {
			return styleSubtle.Render("Waiting for the next zone to finish enumerating…")
		}
		if m.total > 0 {
			return styleSubtle.Render("Running the checks that cover all targets…")
		}
		return styleSubtle.Render("Waiting for the first target…")
	}
	var b strings.Builder
	first := m.active[0]
	if len(m.active) > 1 { // one line per target in progress, then detail for the oldest
		for _, t := range m.active {
			stage := m.stages[t].stage
			if stage == "" {
				stage = "starting"
			}
			b.WriteString(m.spin.View() + " " + styleAccent.Render(t) + styleSubtle.Render("  "+stage) + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString(styleHeading.Render(first) + "\n\n")
	info := m.stages[first]
	cur := -1
	for i, s := range runner.Stages {
		if s == info.stage {
			cur = i
		}
	}
	for i, s := range runner.Stages {
		switch {
		case i < cur:
			b.WriteString(styleGood.Render("✓ ") + s + "\n")
		case i == cur:
			b.WriteString(m.spin.View() + " " + styleAccent.Render(s) + "\n")
		default:
			b.WriteString(styleSubtle.Render("○ "+s) + "\n")
		}
	}
	if info.partial != nil && info.partial.Resolved {
		b.WriteString("\n" + renderOverview(*info.partial, nseRunFromConfig(m.cfg), width-2))
	}
	lines := strings.Split(b.String(), "\n")
	if len(lines) > height {
		lines = append(lines[:height-1], styleSubtle.Render("…"))
	}
	return clipLines(lines, width-2)
}

func (m Model) viewResults(title string) string {
	if m.out == nil || len(m.out.Results) == 0 {
		return title + "\n\nNo targets.\n" + styleHelp.Render("n new scan · q quit")
	}
	hdrInfo := fmt.Sprintf("%d targets · %s", len(m.out.Results), m.out.RunDatetime)
	if m.live {
		hdrInfo = fmt.Sprintf("%d targets finished · scan did not complete", len(m.out.Results))
	}
	if n := m.out.ToolMetadata.ExcludedTargets; n != nil && *n > 0 {
		hdrInfo += fmt.Sprintf(" · %d not connected, left out", *n)
	}
	if f := m.filterSummary(); f != "" {
		hdrInfo += " · " + f
	}
	hdr := xansi.Truncate(fmt.Sprintf("%s  %s", title, styleSubtle.Render(hdrInfo)), max(20, m.width-1), "…")
	foot := m.searchLine() + m.legend() + "\n" + m.helpLine("↑/↓ target · ←/→ tab · pgup/pgdn scroll · p priorities · / search · f flagged · c connected · o sort · v sign off · e export") + "\n" +
		m.helpLine("ctrl+o open saved scan · [/] resize list · s save JSON · n new scan · d deps · q quit")
	if m.status != "" {
		foot = xansi.Truncate(m.status, max(20, m.width-1), "…") + "\n" + foot
	}
	return hdr + "\n\n" + m.resultsBody() + "\n" + foot
}

// resultsBody renders the target list beside the tabbed detail pane.
func (m Model) resultsBody() string {
	lw := m.listWidth()
	listRows := m.listRows()
	start := 0
	if m.cursor >= listRows {
		start = m.cursor - listRows + 1
	}
	var rows []string
	view, tree := m.rows()
	worst := m.worst
	if len(worst) != len(m.out.Results) {
		worst = worstSeverities(m.out)
	}
	for i := start; i < len(view) && i < start+listRows; i++ {
		r := m.out.Results[view[i]]
		dot := marker(r, worst[view[i]])
		// Pane content is lw-2 wide (padding); the marker, dot and space take
		// 3, and the branch and tag their own width.
		branch, tag := tree[i], sanTag(r)
		name := xansi.Truncate(r.Target, max(4, lw-5-xansi.StringWidth(branch)-len(tag)), "…")
		bar := " "
		if i == m.cursor {
			bar, name = styleSelected.Render("▌"), styleSelected.Render(name)
		}
		line := xansi.Truncate(bar+styleSubtle.Render(branch)+dot+" "+name+styleSubtle.Render(tag), lw-2, "…")
		rows = append(rows, line)
	}
	if len(rows) == 0 {
		rows = append(rows, styleSubtle.Render(" no targets match"))
	}
	left := stylePane.Width(lw).Height(listRows).Render(strings.Join(rows, "\n"))

	var tabs []string
	for i, t := range tabNames {
		if i == m.tab {
			tabs = append(tabs, styleTabOn.Render(t))
		} else {
			tabs = append(tabs, styleTabOff.Render(t))
		}
	}
	if m.detailScrolls() { // show that pgup/pgdn have somewhere to go
		tabs = append(tabs, styleSubtle.Render(fmt.Sprintf("  ↕ %d%%", int(m.detail.ScrollPercent()*100))))
	}
	right := lipgloss.JoinVertical(lipgloss.Left,
		// Clip the tab row to the pane so a narrow terminal cannot wrap it.
		xansi.Truncate(lipgloss.JoinHorizontal(lipgloss.Top, tabs...), m.detail.Width+4, "…"),
		stylePane.Width(m.detail.Width+2).Render(m.detail.View()),
	)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, " ", right)
}

func (m Model) reviewHint() string {
	if m.out != nil {
		return " · ctrl+o last results"
	}
	return " · ctrl+o open a saved scan"
}

// searchLine is the search box, shown above the key help while it is open.
func (m Model) searchLine() string {
	if !m.searching {
		return ""
	}
	return m.search.View() + styleSubtle.Render("   enter keep · esc clear") + "\n"
}

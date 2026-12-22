package tui

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"ctz/internal/checkpoint"
	"ctz/internal/config"
	"ctz/internal/sanitize"
)

// resumePrompt is the popup that asks what to do with an unfinished scan found
// in the output directory of the scan about to start.
type resumePrompt struct {
	cfg    config.Config // the form's options, for whichever scan is started
	info   checkpoint.Info
	cursor int // index into resumeChoices
}

// The first choice is the one selected when the popup opens, so it must be the
// one that loses nothing.
var resumeChoices = []struct{ label, help string }{
	{"Resume it", "continue with the options it was started with, not the form's"},
	{"Discard it and start a new scan", "delete its finished targets and scan with the form's options"},
}

// requestScan starts a scan with the form's options, asking first when an
// unfinished scan is in the way.
func (m Model) requestScan(cfg config.Config) (Model, tea.Cmd) {
	// Resume also keeps a checkpoint when Save JSON is off, and starts a new
	// scan when there is none to continue.
	cfg.Resume, cfg.Restart = true, false
	m.refreshDeps()
	if req, _ := depCounts(m.deps); len(req) > 0 {
		return m.startScan(cfg) // reports the missing tools
	}
	info, ok, err := checkpoint.Inspect(cfg.OutDir)
	if err != nil {
		m.form.err = "cannot read the unfinished scan: " + sanitize.Text(err.Error())
		return m, nil
	}
	if !ok {
		return m.startScan(cfg)
	}
	m.resume = &resumePrompt{cfg: cfg, info: info}
	return m, nil
}

func (m Model) updateResumePrompt(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	p := *m.resume
	m.resume = &p
	switch msg.String() {
	case "up", "k", "shift+tab":
		p.cursor = max(0, p.cursor-1)
	case "down", "j", "tab":
		p.cursor = min(len(resumeChoices)-1, p.cursor+1)
	case "esc", "q":
		m.resume = nil
	case "enter":
		m.resume = nil
		if p.cursor == 1 {
			if err := checkpoint.Discard(p.cfg.OutDir); err != nil {
				m.form.err = "unfinished scan not discarded: " + sanitize.Text(err.Error())
				return m, nil
			}
		}
		return m.startScan(p.cfg)
	}
	return m, nil
}

func (m Model) renderResumePrompt() string {
	p := m.resume
	width := max(30, min(depBoxWidth, m.width-4))
	zones := "unknown"
	if n := len(p.info.Zones); n > 0 {
		zones = sanitize.Text(p.info.Zones[0])
		if n > 1 {
			zones += fmt.Sprintf(" +%d zone(s)", n-1)
		}
	}
	started := "unknown"
	if !p.info.Started.IsZero() {
		started = p.info.Started.Local().Format("2006-01-02 15:04")
	}
	row := func(label, value string) string {
		return styleSubtle.Render(fmt.Sprintf("%-10s", label)) + value
	}
	lines := []string{
		styleHeading.Render("Unfinished scan found"),
		"",
		row("Zone", zones),
		row("Started", started),
		row("Finished", fmt.Sprintf("%d target(s)", p.info.Done)),
		row("File", sanitize.Text(p.info.Path)),
		"",
	}
	for i, c := range resumeChoices {
		marker, label := "  ", c.label
		if i == p.cursor {
			marker, label = styleSelected.Render("▌ "), styleSelected.Render(label)
		}
		lines = append(lines, marker+label, "    "+styleSubtle.Render(c.help))
	}
	lines = append(lines, "", styleHelp.Render("↑/↓ choose · enter confirm · esc back to the form"))
	return stylePane.BorderForeground(colAccent).Padding(1, 2).Width(width).Render(clipLines(lines, width-4))
}

// checkpointHint is added to the form's message after a scan stops early.
const checkpointHint = "ctrl+r asks whether to resume or discard it"

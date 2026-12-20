package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"ctz/internal/report"
	"ctz/internal/sanitize"
)

// browser is the popup that lists saved scans to open.
type browser struct {
	dirs    []string
	files   []report.Info
	loading bool
	cursor  int
	typing  bool // the path box has the keyboard
	input   textinput.Model
	err     string
}

// filesMsg carries a finished listing; dirs says which request it answers.
type filesMsg struct {
	dirs  []string
	files []report.Info
}

// openBrowser shows the popup and starts listing dirs.
func (m *Model) openBrowser(dirs ...string) tea.Cmd {
	in := textinput.New()
	in.Prompt = "path: "
	in.Placeholder = "results file, or a folder to list"
	in.CharLimit = 4096
	m.browser = &browser{dirs: dirs, loading: true, input: in}
	return func() tea.Msg { return filesMsg{dirs: dirs, files: report.List(dirs...)} }
}

// scanDirs is where to look for saved scans: the form's output directory, the
// folder of the file on screen, and the working directory.
func (m *Model) scanDirs() []string {
	var dirs []string
	add := func(d string) {
		if d = filepath.Clean(d); !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	// Not expanded: a scan takes the output directory literally, "~" included.
	add(m.form.lenientConfig().OutDir)
	if m.openPath != "" {
		add(filepath.Dir(m.openPath))
	}
	add(".")
	return dirs
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[1:])
		}
	}
	return path
}

func (m *Model) filesListed(msg filesMsg) {
	if m.browser == nil || strings.Join(m.browser.dirs, "\x00") != strings.Join(msg.dirs, "\x00") {
		return // closed, or showing another folder by now
	}
	b := *m.browser
	b.files, b.loading, b.cursor = msg.files, false, 0
	m.browser = &b
}

func (m Model) updateBrowser(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	b := *m.browser
	m.browser = &b
	open := func(path string) (tea.Model, tea.Cmd) {
		if err := m.openSaved(path); err != nil {
			b.err = "cannot open: " + sanitize.Text(err.Error())
			return m, nil
		}
		m.browser = nil
		return m, nil
	}
	if b.typing {
		switch msg.String() {
		case "esc":
			b.typing = false
			b.input.Blur()
		case "enter":
			path := expandHome(strings.TrimSpace(b.input.Value()))
			if path == "" {
				return m, nil
			}
			if st, err := os.Stat(path); err == nil && st.IsDir() {
				return m, m.openBrowser(path)
			}
			return open(path)
		default:
			var c tea.Cmd
			b.input, c = b.input.Update(msg)
			return m, c
		}
		return m, nil
	}
	switch msg.String() {
	case "up", "k":
		b.cursor = max(0, b.cursor-1)
	case "down", "j":
		b.cursor = max(0, min(len(b.files)-1, b.cursor+1))
	case "/":
		b.typing, b.err = true, ""
		return m, b.input.Focus()
	case "enter":
		if b.cursor < len(b.files) {
			return open(b.files[b.cursor].Path)
		}
	case "esc", "q", "ctrl+o":
		m.browser = nil
	}
	return m, nil
}

func (m Model) renderBrowser() string {
	b := m.browser
	width := max(30, min(depBoxWidth, m.width-4))
	lines := []string{
		styleHeading.Render("Open a saved scan"),
		styleSubtle.Render("Looking in " + sanitize.Text(strings.Join(b.dirs, ", ")) + " and folders directly inside"),
		"",
	}
	switch {
	case b.loading:
		lines = append(lines, styleSubtle.Render("Looking for saved scans…"))
	case len(b.files) == 0:
		lines = append(lines, styleSubtle.Render("No saved scans found. Press / to type a path."))
	}
	from, to := window(b.cursor, len(b.files), (m.height-15)/2) // two lines each
	for i := from; i < to; i++ {
		f := b.files[i]
		name := sanitize.Text(f.Path)
		marker := "  "
		if i == b.cursor {
			marker, name = styleSelected.Render("▌ "), styleSelected.Render(name)
		}
		info := []string{sanitize.Text(f.RunDatetime), fmt.Sprintf("%d target(s)", f.Targets)}
		for _, sev := range []string{"critical", "high", "medium"} {
			if n := f.Severities[sev]; n > 0 {
				info = append(info, fmt.Sprintf("%d %s", n, sev))
			}
		}
		if len(f.Zones) > 0 {
			zones := sanitize.Text(f.Zones[0])
			if len(f.Zones) > 1 {
				zones += fmt.Sprintf(" +%d zone(s)", len(f.Zones)-1)
			}
			info = append(info, zones)
		}
		lines = append(lines, marker+name, "    "+styleSubtle.Render(strings.Join(info, " · ")))
	}
	lines = append(lines, "")
	if m.unsaved && !m.live {
		lines = append(lines, styleWarn.Render("The scan on screen is not saved. esc, then s, saves it first."))
	}
	if b.err != "" {
		lines = append(lines, styleBad.Render(b.err))
	}
	if b.typing {
		lines = append(lines, b.input.View(), styleHelp.Render("enter open · esc back to the list"))
	} else {
		lines = append(lines, styleHelp.Render("↑/↓ choose · enter open · / type a path · esc close"))
	}
	return stylePane.BorderForeground(colAccent).Padding(1, 2).Width(width).Render(clipLines(lines, width-4))
}

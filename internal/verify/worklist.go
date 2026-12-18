package verify

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"

	"ctz/internal/model"
	"ctz/internal/sanitize"
)

// Row is one worklist line: an item on a target, with its sign-off.
type Row struct {
	Target string
	IP     string
	Item   Item
	Status string // "" when not verified yet
	Date   string
}

// Open reports whether the row still needs attention.
func (r Row) Open() bool { return r.Status == "" || r.Status == Vulnerable }

// StatusText is the status as shown to people.
func (r Row) StatusText() string {
	if r.Status == "" {
		return "to verify"
	}
	return r.Status
}

// Worklist lists every item of every target: open rows first, each group in
// target order.
func Worklist(out *model.Output) []Row {
	if out == nil {
		return nil
	}
	var open, closed []Row
	for _, r := range out.Results {
		for _, it := range Items(r) {
			row := Row{Target: r.Target, IP: r.IPAddress, Item: it}
			for _, v := range r.Verification {
				if v.Check == it.Check {
					row.Status, row.Date = v.Status, v.Date
				}
			}
			if row.Open() {
				open = append(open, row)
			} else {
				closed = append(closed, row)
			}
		}
	}
	return append(open, closed...)
}

// cell makes remote text safe for a table cell: no control characters, and no
// leading character a spreadsheet would run as a formula.
func cell(s string) string {
	s = strings.Join(strings.Fields(sanitize.Text(s)), " ")
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		s = "'" + s
	}
	return s
}

// CSV renders the worklist as CSV with a header row.
func CSV(rows []Row) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"target", "ip", "check", "finding", "status", "date", "detail", "how_to_verify"})
	for _, r := range rows {
		_ = w.Write([]string{cell(r.Target), cell(r.IP), r.Item.Check, cell(r.Item.Label), r.StatusText(), r.Date, cell(r.Item.Detail), cell(r.Item.HowTo)})
	}
	w.Flush()
	return buf.Bytes()
}

// Markdown renders the worklist as a checklist: open items first, then the
// ones already signed off.
func Markdown(rows []Row, title string) []byte {
	md := func(s string) string {
		return strings.NewReplacer("|", `\|`, "<", "&lt;", "[", `\[`).Replace(strings.Join(strings.Fields(sanitize.Text(s)), " "))
	}
	var b strings.Builder
	open := 0
	for _, r := range rows {
		if r.Open() {
			open++
		}
	}
	fmt.Fprintf(&b, "# Verification worklist: %s\n\n%d to verify, %d signed off.\n", md(title), open, len(rows)-open)
	if open > 0 {
		b.WriteString("\n## To verify\n\n")
		for _, r := range rows {
			if !r.Open() {
				continue
			}
			note := ""
			if r.Status == Vulnerable {
				note = " (confirmed vulnerable)"
			}
			fmt.Fprintf(&b, "- [ ] **%s** (%s): %s%s\n  - %s\n  - %s\n", md(r.Target), md(r.IP), md(r.Item.Label), note, md(r.Item.Detail), md(r.Item.HowTo))
		}
	}
	if open < len(rows) {
		b.WriteString("\n## Signed off\n\n")
		for _, r := range rows {
			if !r.Open() {
				fmt.Fprintf(&b, "- [x] **%s**: %s, %s on %s\n", md(r.Target), md(r.Item.Label), r.Status, r.Date)
			}
		}
	}
	return []byte(b.String())
}

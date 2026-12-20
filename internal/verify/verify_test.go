package verify

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctz/internal/httpev"
	"ctz/internal/model"
)

func target(name, php string, iis string) model.TargetResult {
	ep := model.HTTPEndpoint{URL: "https://" + name, Port: 443, Reachable: true}
	if php != "" {
		ep.PHPCVEFindings = httpev.AssessPHPCVE(map[string]string{"x-powered-by": "PHP/" + php})
	}
	if iis != "" {
		ep.NemesIIS = &model.NemesIIS{Checked: true, Assessment: iis}
	}
	return model.TargetResult{Target: name, IPAddress: "192.0.2.1", Resolved: true, Connected: true,
		HTTP: model.HTTPResult{Checked: true, Endpoints: []model.HTTPEndpoint{ep}}}
}

func TestItems(t *testing.T) {
	if n := len(Items(target("clean.example.com", "8.4.28", httpev.IISInconclusive))); n != 0 {
		t.Errorf("patched PHP and no IIS banner should need nothing, got %d items", n)
	}
	items := Items(target("a.example.com", "8.2.10", httpev.IISAspNet))
	if len(items) != 2 || items[0].Check != PHP || items[0].Label != "PHP 8.2.10" || items[1].Check != NemesIIS || items[1].Label != "ASP.NET" {
		t.Fatalf("items = %+v", items)
	}
	for _, it := range items {
		if it.HowTo == "" || it.Detail == "" || it.Evidence == "" {
			t.Errorf("incomplete item: %+v", it)
		}
	}
	n := httpev.AssessNode2Shell(map[string]string{"server": "Node.js/22.23.3"})
	r := model.TargetResult{Target: "n.example.com", HTTP: model.HTTPResult{Endpoints: []model.HTTPEndpoint{{Node2Shell: &n}}}}
	if it := Items(r); len(it) != 1 || it[0].Check != Node2Shell || it[0].Label != "Node.js 22.23.3" {
		t.Errorf("node items = %+v", it)
	}
	ok := httpev.AssessNode2Shell(map[string]string{"server": "Node.js/22.23.4"})
	r.HTTP.Endpoints[0].Node2Shell = &ok
	if len(Items(r)) != 0 {
		t.Error("a patched Node.js banner should need nothing")
	}
}

func TestStoreSignOffLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "verified.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	r := target("a.example.com", "8.2.10", httpev.IISDetected)
	items := Items(r)
	if OpenCount(r) != 2 {
		t.Fatalf("open = %d", OpenCount(r))
	}
	if err := s.Set(r.Target, items[0], Patched); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(r.Target, items[1], Vulnerable); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("store file should be 0600: %v", st)
	}

	// A later scan that sees the same thing keeps the sign-offs.
	again, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	later := target("a.example.com", "8.2.10", httpev.IISDetected)
	again.Apply(&later)
	if Status(later, PHP) != Patched || Status(later, NemesIIS) != Vulnerable {
		t.Fatalf("verification = %+v", later.Verification)
	}
	if OpenCount(later) != 1 { // confirmed vulnerable stays open
		t.Errorf("open = %d, want 1", OpenCount(later))
	}
	if later.Verification[0].Date == "" || !strings.HasPrefix(later.Verification[0].Evidence, "PHP 8.2.10 (CVE-") {
		t.Errorf("sign-off details missing: %+v", later.Verification[0])
	}

	// A changed version is a new question: the old sign-off no longer applies.
	changed := target("a.example.com", "8.2.20", httpev.IISDetected)
	again.Apply(&changed)
	if Status(changed, PHP) != "" || Status(changed, NemesIIS) != Vulnerable {
		t.Errorf("stale sign-off applied: %+v", changed.Verification)
	}
	// So is a newly tracked flaw in the same version: "PHP 8.2.10" is what was
	// recorded when only the October CVEs were checked.
	old, _ := OpenStore("")
	old.Targets[r.Target] = map[string]Entry{PHP: {Status: Patched, Evidence: "PHP 8.2.10", Date: "2026-11-01"}}
	newer := target("a.example.com", "8.2.10", "")
	old.Apply(&newer)
	if Status(newer, PHP) != "" {
		t.Error("a sign-off given before the November CVEs must not cover them")
	}
	other := target("b.example.com", "8.2.10", "")
	again.Apply(&other)
	if len(other.Verification) != 0 {
		t.Error("a sign-off must not carry to another target")
	}

	// Clearing removes it.
	if err := again.Set(r.Target, items[0], ""); err != nil {
		t.Fatal(err)
	}
	again.Apply(&later)
	if Status(later, PHP) != "" {
		t.Error("cleared sign-off still applied")
	}

	// A store with no path works in memory and writes nothing.
	mem, _ := OpenStore("")
	if err := mem.Set("x", items[0], Accepted); err != nil {
		t.Errorf("in-memory store: %v", err)
	}
	if _, err := OpenStore(filepath.Join(t.TempDir(), "missing.json")); err != nil {
		t.Errorf("a missing file should give an empty store: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{nope"), 0o600)
	if _, err := OpenStore(bad); err == nil {
		t.Error("a corrupt store should be reported")
	}
}

func TestWorklistAndExports(t *testing.T) {
	a := target("a.example.com", "8.2.10", "")
	b := target("b.example.com", "8.3.1", httpev.IISAspNet)
	b.Verification = []model.Verification{{Check: PHP, Status: Patched, Evidence: "PHP 8.3.1", Date: "2026-12-18"}}
	evil := target("=cmd.example.com", "8.2.10", "")
	evil.IPAddress = "+1\x1b[2J"
	out := &model.Output{Domain: "example.com", Results: []model.TargetResult{a, b, evil, target("c.example.com", "", "")}}

	rows := Worklist(out)
	if len(rows) != 4 {
		t.Fatalf("rows = %d", len(rows))
	}
	if !rows[0].Open() || !rows[1].Open() || !rows[2].Open() || rows[3].Open() || rows[3].Target != "b.example.com" || rows[3].Item.Check != PHP {
		t.Errorf("open rows should come first, signed-off last: %+v", rows)
	}

	recs, err := csv.NewReader(strings.NewReader(string(CSV(rows)))).ReadAll()
	if err != nil || len(recs) != 5 || recs[0][0] != "target" {
		t.Fatalf("csv: %v %v", err, recs)
	}
	for _, rec := range recs[1:] {
		for _, c := range rec {
			if c != "" && strings.ContainsAny(c[:1], "=+-@") || strings.ContainsRune(c, '\x1b') {
				t.Errorf("unsafe CSV cell %q", c)
			}
		}
	}
	md := string(Markdown(rows, out.Domain))
	for _, want := range []string{"# Verification worklist: example.com", "3 to verify, 1 signed off", "## To verify", "- [ ] **a.example.com**", "php -v", "## Signed off", "- [x] **b.example.com**: PHP 8.3.1, patched on 2026-12-18"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if strings.ContainsRune(md, '\x1b') {
		t.Error("markdown kept a control character")
	}
	if Worklist(nil) != nil || len(Worklist(&model.Output{})) != 0 {
		t.Error("empty output should give an empty worklist")
	}
}

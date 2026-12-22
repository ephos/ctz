package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"ctz/internal/config"
	"ctz/internal/execx"
	"ctz/internal/report"
)

// fakeExec stands in for subfinder, nmap, nuclei and friends.
func fakeExec(port string) execx.Runner {
	return func(ctx context.Context, name string, args ...string) (execx.Result, error) {
		flag := func(f string) string {
			for i, a := range args {
				if a == f && i+1 < len(args) {
					return args[i+1]
				}
			}
			return ""
		}
		switch name {
		case "subfinder":
			return execx.Result{}, os.WriteFile(flag("-o"), []byte("localhost\nunrelated.example.org\n"), 0o600)
		case "nmap":
			xml := fmt.Sprintf(`<nmaprun><host><ports><port protocol="tcp" portid="%s"><state state="open"/><service name="http" product="Go" version="1"/></port></ports></host></nmaprun>`, port)
			return execx.Result{}, os.WriteFile(flag("-oX"), []byte(xml), 0o600)
		case "nuclei":
			line := `{"template-id":"t1","info":{"name":"Thing","severity":"high"},"matched-at":"http://localhost","host":"localhost","port":80,"type":"http"}`
			return execx.Result{}, os.WriteFile(flag("-o"), []byte(line+"\n"+line+"\nnot json\n"), 0o600)
		}
		return execx.Result{}, fmt.Errorf("unexpected command %s", name)
	}
}

func TestRunEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/7.4.33")
		fmt.Fprint(w, "<title>Hi</title>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	cfg := config.Default()
	cfg.Domain = "localhost"
	cfg.HTTPEvidence, cfg.ServiceVersion, cfg.Nuclei = true, true, true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var events []Event
	r := &Runner{Cfg: cfg, Exec: fakeExec(u.Port()), Emit: func(e Event) { events = append(events, e) }}
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out.Domain != "localhost" || len(out.Results) != 1 {
		t.Fatalf("unexpected output: %+v", out)
	}
	res := out.Results[0]
	if !res.Resolved || !res.Connected || len(res.HTTP.Endpoints) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.WebServer == nil || *res.WebServer != "Go 1" { // no Server header, so nmap's product
		t.Errorf("web_server = %v", res.WebServer)
	}
	if out.ToolMetadata.ExcludedTargets != nil {
		t.Error("excluded_targets should be absent without --connected-only")
	}
	ep := res.HTTP.Endpoints[0]
	if !ep.Reachable || len(ep.PHPCVEFindings) != 4 {
		t.Errorf("endpoint: %+v", ep)
	}
	if len(out.Nuclei.Findings) != 1 || len(out.Nuclei.Errors) != 1 {
		t.Errorf("nuclei dedupe/errors: %+v", out.Nuclei)
	}
	var sawPHP, sawNuclei, sawVersion bool
	for _, h := range out.PrioritizationHint {
		switch h.Category {
		case "PHP CVE Exposure":
			sawPHP = true
		case "nuclei":
			sawNuclei = true
		case "service-version":
			sawVersion = true
		}
	}
	if !sawPHP || !sawNuclei || !sawVersion {
		t.Errorf("hints missing: php=%v nuclei=%v version=%v", sawPHP, sawNuclei, sawVersion)
	}
	var progress bool
	for _, e := range events {
		if e.Total == 1 && e.Index == 1 {
			progress = true
		}
	}
	if !progress {
		t.Error("no progress event emitted")
	}

	// JSON shape: same top-level keys as the original schema.
	data, err := report.JSON(out)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	// A full result (HTTP evidence, nuclei, hints) survives save and load.
	path, err := report.Save(out, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := report.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// Key order inside free-form objects (hint evidence, raw tool output) is
	// not kept, so compare the content rather than the bytes.
	again, _ := report.JSON(loaded)
	var before, after any
	if json.Unmarshal(data, &before) != nil || json.Unmarshal(again, &after) != nil || !reflect.DeepEqual(before, after) {
		t.Error("loaded results differ from saved ones")
	}
	for _, k := range []string{"domain", "source_ip", "run_datetime", "results", "nuclei", "zap", "prioritization_hints", "tool_metadata"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing top-level key %q", k)
		}
	}
	if !strings.Contains(string(data), `"schema_version": "2.0"`) {
		t.Error("schema_version missing")
	}
	var feat struct {
		ToolMetadata struct {
			FeaturesEnabled map[string]bool `json:"features_enabled"`
		} `json:"tool_metadata"`
	}
	_ = json.Unmarshal(data, &feat)
	if !feat.ToolMetadata.FeaturesEnabled["http_evidence"] || feat.ToolMetadata.FeaturesEnabled["zap"] {
		t.Errorf("features: %v", feat.ToolMetadata.FeaturesEnabled)
	}
	// Key order within features_enabled matches the original script.
	if i, j := strings.Index(string(data), `"service_version"`), strings.Index(string(data), `"zap": false`); i < 0 || j < i {
		t.Error("features_enabled order not preserved")
	}
}

func TestRunSubfinderFailure(t *testing.T) {
	cfg := config.Default()
	cfg.Domain = "example.com"
	r := &Runner{Cfg: cfg, Exec: func(context.Context, string, ...string) (execx.Result, error) {
		return execx.Result{ExitCode: 1}, nil
	}}
	if _, err := r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "subfinder failed for example.com") {
		t.Errorf("err = %v", err)
	}
}

func TestSaveAndColorize(t *testing.T) {
	cfg := config.Default()
	cfg.Domain = "localhost"
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := &Runner{Cfg: cfg, Exec: fakeExec(u.Port())}
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir() + "/nested"
	path, err := report.Save(out, dir)
	if err != nil || !strings.HasPrefix(filepath.Base(path), "connectivity-results-") {
		t.Fatalf("path=%q err=%v", path, err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "\x1b[") || !json.Valid(data) {
		t.Error("saved JSON must be plain and valid")
	}
	colored := report.Colorize(data)
	if !strings.Contains(colored, "\x1b[") {
		t.Error("expected ANSI colors on console output")
	}
	if stripped := stripANSI(colored); stripped != string(data) {
		t.Error("colorized output must equal plain JSON once ANSI is stripped")
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestRunNemesIIS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.Domain, cfg.NemesIIS = "localhost", true
	cfg.ApplyImplied()
	out, err := (&Runner{Cfg: cfg, Exec: fakeExec(u.Port())}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range out.PrioritizationHint {
		found = found || h.Category == "NemesIIS Exposure" && h.SeverityHint == "high"
	}
	data, _ := report.JSON(out)
	if !found || !strings.Contains(string(data), `"assessment": "iis_detected"`) || !strings.Contains(string(data), `"nemesiis": true`) {
		t.Errorf("NemesIIS result missing from output:\n%s", data)
	}
}

func TestRunConnectedOnly(t *testing.T) {
	// nmap reports the host with no open ports, and port 1 is closed for the
	// connect probe, so localhost resolves but is not connected.
	exec := func(ctx context.Context, name string, args ...string) (execx.Result, error) {
		for i, a := range args {
			if a == "-o" && name == "subfinder" {
				return execx.Result{}, os.WriteFile(args[i+1], []byte("localhost\n"), 0o600)
			}
			if a == "-oX" {
				return execx.Result{}, os.WriteFile(args[i+1], []byte(`<nmaprun><host><ports></ports></host></nmaprun>`), 0o600)
			}
		}
		return execx.Result{}, fmt.Errorf("unexpected command %s", name)
	}
	run := func(only bool) (int, *int, int, []byte) {
		cfg := config.Default()
		cfg.Domain, cfg.Ports, cfg.ConnectedOnly = "localhost", "1", only
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		done := 0
		r := &Runner{Cfg: cfg, Exec: exec, Emit: func(e Event) {
			if e.Done != nil {
				done++
			}
		}}
		out, err := r.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		data, err := report.JSON(out)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.Results), out.ToolMetadata.ExcludedTargets, done, data
	}

	n, excluded, done, data := run(false)
	if n != 1 || excluded != nil || done != 1 {
		t.Errorf("default: results=%d excluded=%v done events=%d", n, excluded, done)
	}
	if !strings.Contains(string(data), `"connected": false`) || !strings.Contains(string(data), `"web_server": null`) || !strings.Contains(string(data), `"connected_only": false`) {
		t.Errorf("default JSON should list the unconnected target:\n%s", data)
	}

	n, excluded, done, data = run(true)
	if n != 0 || excluded == nil || *excluded != 1 || done != 0 {
		t.Errorf("connected only: results=%d excluded=%v done events=%d", n, excluded, done)
	}
	if !strings.Contains(string(data), `"results": []`) || !strings.Contains(string(data), `"excluded_targets": 1`) || !strings.Contains(string(data), `"connected_only": true`) {
		t.Errorf("connected-only JSON:\n%s", data)
	}
}

func TestRunConcurrentTargets(t *testing.T) {
	const hosts = 9
	exec := func(ctx context.Context, name string, args ...string) (execx.Result, error) {
		for i, a := range args {
			if a == "-o" && name == "subfinder" {
				var b strings.Builder
				for h := 0; h < hosts; h++ {
					fmt.Fprintf(&b, "h%d.scan.test\n", h)
				}
				return execx.Result{}, os.WriteFile(args[i+1], []byte(b.String()), 0o600)
			}
			if a == "-oX" {
				xml := `<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port></ports></host></nmaprun>`
				return execx.Result{}, os.WriteFile(args[i+1], []byte(xml), 0o600)
			}
		}
		return execx.Result{}, fmt.Errorf("unexpected command %s", name)
	}
	cfg := config.Default()
	cfg.Domain, cfg.Ports, cfg.Concurrency, cfg.ServiceVersion = "scan.test", "22", 4, true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var started, finished, done, maxIndex int
	r := &Runner{Cfg: cfg, Exec: exec,
		Resolve: func(context.Context, string) string { return "192.0.2.1" },
		// Not synchronized on purpose: the runner must deliver events one at a time.
		Emit: func(e Event) {
			switch {
			case e.Total > 0:
				started++
				maxIndex = max(maxIndex, e.Index)
			case e.Finished:
				finished++
			case e.Done != nil:
				done++
			}
		}}
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := hosts + 1 // the zone itself is a target too
	if len(out.Results) != want || started != want || finished != want || done != want || maxIndex != want {
		t.Errorf("results=%d started=%d finished=%d done=%d maxIndex=%d, want %d each", len(out.Results), started, finished, done, maxIndex, want)
	}
	for i := 1; i < len(out.Results); i++ {
		if out.Results[i-1].Target >= out.Results[i].Target {
			t.Errorf("results not sorted by target: %s before %s", out.Results[i-1].Target, out.Results[i].Target)
		}
	}
	if len(out.PrioritizationHint) != 2*want { // exposed SSH and its version, per target
		t.Errorf("hints = %d, want %d", len(out.PrioritizationHint), 2*want)
	}
	if out.ToolMetadata.Options.Concurrency != 4 {
		t.Errorf("concurrency option = %d", out.ToolMetadata.Options.Concurrency)
	}

	// A saved run loads back to the same document.
	data, _ := report.JSON(out)
	path, err := report.Save(out, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := report.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := report.JSON(loaded)
	if string(again) != string(data) {
		t.Error("loaded results do not match what was saved")
	}
	bad := path + ".bad"
	os.WriteFile(bad, []byte(`{"hello": 1}`), 0o600)
	if _, err := report.Load(bad); err == nil {
		t.Error("Load accepted a file that is not a ctz result")
	}
}

// zoneExec fakes the tools for two zones. Zones are enumerated in name order,
// so a.one.test comes first and one.test second. onSubfinder
// runs before subfinder answers for a zone; calls records every command.
func zoneExec(calls *[]string, mu *sync.Mutex, onSubfinder func(root string) int) execx.Runner {
	return func(ctx context.Context, name string, args ...string) (execx.Result, error) {
		arg := func(f string) string {
			for i, a := range args {
				if a == f && i+1 < len(args) {
					return args[i+1]
				}
			}
			return ""
		}
		switch name {
		case "subfinder":
			root := arg("-d")
			code := onSubfinder(root)
			mu.Lock()
			*calls = append(*calls, "subfinder "+root)
			mu.Unlock()
			found := map[string]string{"one.test": "a.one.test\n", "a.one.test": "b.a.one.test\n"}[root]
			return execx.Result{ExitCode: code}, os.WriteFile(arg("-o"), []byte(found), 0o600)
		case "nmap":
			mu.Lock()
			*calls = append(*calls, "nmap "+args[len(args)-1])
			mu.Unlock()
			xml := `<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`
			return execx.Result{}, os.WriteFile(arg("-oX"), []byte(xml), 0o600)
		}
		return execx.Result{}, fmt.Errorf("unexpected command %s", name)
	}
}

func zoneConfig(t *testing.T) config.Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "zones.txt")
	if err := os.WriteFile(file, []byte("one.test\na.one.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DomainsFile, cfg.Ports = file, "22"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestZoneTargetsAreScannedWhileLaterZonesEnumerate(t *testing.T) {
	var (
		mu       sync.Mutex
		calls    []string
		queued   []Event
		ready    []Event
		zoneOf   = map[string]string{}
		done     = map[string]int{}
		firstOne = make(chan struct{}) // closed when a target of the first zone has finished
		once     sync.Once
		waited   bool
	)
	// Enumeration of the second zone does not return until a target from the
	// first zone has been scanned. That can only happen if scans start early.
	exec := zoneExec(&calls, &mu, func(root string) int {
		if root == "one.test" { // the second zone
			select {
			case <-firstOne:
				waited = true
			case <-time.After(5 * time.Second):
			}
		}
		return 0
	})
	r := &Runner{Cfg: zoneConfig(t), Exec: exec,
		Resolve: func(context.Context, string) string { return "192.0.2.1" },
		Emit: func(e Event) {
			switch {
			case e.ZoneReady:
				ready = append(ready, e)
			case e.Queued > 0:
				queued = append(queued, e)
			case e.Done != nil:
				done[e.Target]++
			case e.Finished:
				zoneOf[e.Target] = e.Zone
				once.Do(func() { close(firstOne) })
			}
		}}
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !waited {
		t.Fatal("no target of the first zone was scanned while the second zone was being enumerated")
	}
	// a.one.test is the first zone's root and is found again by the second
	// zone: it must be scanned once.
	want := []string{"a.one.test", "b.a.one.test", "one.test"}
	if len(out.Results) != len(want) {
		t.Fatalf("results = %d, want %d", len(out.Results), len(want))
	}
	for i, w := range want {
		if out.Results[i].Target != w || done[w] != 1 {
			t.Errorf("target %d = %s (scanned %d times), want %s once", i, out.Results[i].Target, done[w], w)
		}
	}
	if len(queued) != 2 || queued[0].Queued != 2 || !queued[0].Enumerating || queued[1].Queued != 3 || queued[1].Enumerating {
		t.Errorf("queued events = %+v", queued)
	}
	if len(out.Domains) != 2 {
		t.Errorf("domains = %v", out.Domains)
	}
	// Each zone reports its own size once, leaving out what an earlier zone
	// found, and every target is tagged with the zone that produced it.
	if len(ready) != 2 || ready[0].Zone != "a.one.test" || ready[0].ZoneTargets != 2 || ready[0].Zones != 2 ||
		ready[1].Zone != "one.test" || ready[1].ZoneTargets != 1 {
		t.Errorf("zone events = %+v", ready)
	}
	if zoneOf["a.one.test"] != "a.one.test" || zoneOf["b.a.one.test"] != "a.one.test" || zoneOf["one.test"] != "one.test" {
		t.Errorf("target zones = %v", zoneOf)
	}
}

func TestEnumerateFirstHoldsScansUntilEveryZoneIsDone(t *testing.T) {
	var (
		mu     sync.Mutex
		calls  []string
		queued []Event
	)
	cfg := zoneConfig(t)
	cfg.EnumerateFirst = true
	exec := zoneExec(&calls, &mu, func(root string) int {
		if root == "one.test" { // the second zone
			time.Sleep(150 * time.Millisecond) // time for an early scan to show up, if one were started
		}
		return 0
	})
	r := &Runner{Cfg: cfg, Exec: exec,
		Resolve: func(context.Context, string) string { return "192.0.2.1" },
		Emit: func(e Event) {
			if e.Queued > 0 {
				queued = append(queued, e)
			}
		}}
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 3 {
		t.Fatalf("results = %d", len(out.Results))
	}
	lastEnum, firstScan := -1, -1
	for i, c := range calls {
		if strings.HasPrefix(c, "subfinder") {
			lastEnum = i
		} else if firstScan < 0 {
			firstScan = i
		}
	}
	if firstScan < lastEnum {
		t.Errorf("a scan ran before enumeration finished: %v", calls)
	}
	if len(queued) != 1 || queued[0].Queued != 3 || queued[0].Enumerating {
		t.Errorf("queued events = %+v", queued)
	}
}

func TestEnumerationFailureStopsRunningScans(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	exec := zoneExec(&calls, &mu, func(root string) int {
		if root == "one.test" { // the second zone
			return 1 // subfinder fails for the second zone
		}
		return 0
	})
	r := &Runner{Cfg: zoneConfig(t), Exec: exec, Resolve: func(context.Context, string) string { return "192.0.2.1" }}
	finished := make(chan error, 1)
	go func() {
		_, err := r.Run(context.Background())
		finished <- err
	}()
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "subfinder failed for one.test") {
			t.Errorf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after an enumeration failure")
	}
}

func TestResumeSkipsFinishedTargetsAndZones(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	resolve := func(context.Context, string) string { return "192.0.2.1" }
	cfg := zoneConfig(t)
	cfg.OutJSON, cfg.OutDir = true, t.TempDir()
	cpPath := filepath.Join(cfg.OutDir, "ctz-checkpoint.jsonl")

	// First run: the first zone (a.one.test, b.a.one.test) is scanned, then
	// enumeration of the second zone fails.
	var (
		finished  int
		firstDone = make(chan struct{})
	)
	r1 := &Runner{Cfg: cfg, Resolve: resolve, Emit: func(e Event) {
		if e.Finished {
			if finished++; finished == 2 {
				close(firstDone)
			}
		}
	}}
	r1.Exec = zoneExec(&calls, &mu, func(root string) int {
		if root == "one.test" {
			select {
			case <-firstDone:
			case <-time.After(20 * time.Second):
			}
			return 1
		}
		return 0
	})
	if _, err := r1.Run(context.Background()); err == nil {
		t.Fatal("the first run should fail")
	}
	if _, err := os.Stat(cpPath); err != nil || r1.CheckpointPath() != cpPath {
		t.Fatalf("a failed run must leave its checkpoint: %v (path %q)", err, r1.CheckpointPath())
	}

	// Starting again without choosing is refused, and nothing is scanned.
	calls = nil
	ok := zoneExec(&calls, &mu, func(string) int { return 0 })
	if _, err := (&Runner{Cfg: cfg, Exec: ok, Resolve: resolve}).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "--resume") || len(calls) != 0 {
		t.Fatalf("err = %v, calls = %v", err, calls)
	}
	// So is resuming with options that change the results.
	other := cfg
	other.Resume, other.ServiceVersion = true, true
	if _, err := (&Runner{Cfg: other, Exec: ok, Resolve: resolve}).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "service_version") || len(calls) != 0 {
		t.Fatalf("err = %v, calls = %v", err, calls)
	}

	// Resume: only the second zone is enumerated and only its target scanned.
	cfg.Resume = true
	var restored, done []string
	r2 := &Runner{Cfg: cfg, Exec: ok, Resolve: resolve, Emit: func(e Event) {
		if e.Finished && e.Restored {
			restored = append(restored, e.Target+"@"+e.Zone)
		}
		if e.Done != nil {
			done = append(done, e.Target)
		}
	}}
	out, err := r2.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(calls)
	if got := strings.Join(calls, "; "); got != "nmap one.test; subfinder one.test" {
		t.Errorf("commands after resume = %q", got)
	}
	sort.Strings(restored)
	if strings.Join(restored, " ") != "a.one.test@a.one.test b.a.one.test@a.one.test" || len(done) != 3 {
		t.Errorf("restored = %v, done = %v", restored, done)
	}
	if ri := out.ToolMetadata.Resume; ri == nil || ri.RestoredTargets != 2 || ri.FirstStarted == "" {
		t.Errorf("resume info = %+v", ri)
	}
	if _, err := os.Stat(cpPath); err != nil {
		t.Errorf("the checkpoint stays until the results are written: %v", err)
	}
	if err := r2.FinishCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cpPath); !errors.Is(err, os.ErrNotExist) {
		t.Error("FinishCheckpoint should delete the checkpoint")
	}

	// The resumed output matches an uninterrupted run of the same scan.
	fresh := zoneConfig(t)
	fresh.DomainsFile = cfg.DomainsFile
	want, err := (&Runner{Cfg: fresh, Exec: zoneExec(&calls, &mu, func(string) int { return 0 }), Resolve: resolve}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	asJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if a, b := asJSON(out.Results), asJSON(want.Results); a != b {
		t.Errorf("results differ after a resume:\n got %s\nwant %s", a, b)
	}
	if a, b := asJSON(out.PrioritizationHint), asJSON(want.PrioritizationHint); a != b || len(out.PrioritizationHint) == 0 {
		t.Errorf("hints differ after a resume:\n got %s\nwant %s", a, b)
	}
	if want.ToolMetadata.Resume != nil {
		t.Error("an uninterrupted run has no resume info")
	}
	// A run that saves nothing keeps no checkpoint.
	if entries, _ := os.ReadDir(filepath.Dir(fresh.DomainsFile)); len(entries) != 1 {
		t.Errorf("unexpected files written: %v", entries)
	}
}

func TestCancelledTargetIsNotCheckpointed(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	cfg := zoneConfig(t)
	cfg.OutJSON, cfg.OutDir, cfg.Concurrency = true, t.TempDir(), 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner := zoneExec(&calls, &mu, func(string) int { return 0 })
	r := &Runner{Cfg: cfg, Resolve: func(context.Context, string) string { return "192.0.2.1" }}
	r.Exec = func(c context.Context, name string, args ...string) (execx.Result, error) {
		if name == "nmap" && args[len(args)-1] == "b.a.one.test" {
			cancel() // the run is interrupted while this target is being scanned
		}
		return inner(c, name, args...)
	}
	if _, err := r.Run(ctx); err == nil {
		t.Fatal("a cancelled run should return an error")
	}
	data, err := os.ReadFile(filepath.Join(cfg.OutDir, "ctz-checkpoint.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"target":{"target":"a.one.test"`) {
		t.Errorf("the target finished before the interrupt should be recorded:\n%s", data)
	}
	if strings.Contains(string(data), `"target":{"target":"b.a.one.test"`) {
		t.Errorf("the interrupted target must not be recorded as finished:\n%s", data)
	}
}

// A host that only answers on a VPN UDP port has something to report, so
// --connected-only keeps it.
func TestRunVPN(t *testing.T) {
	cfg := config.Default()
	cfg.Domain, cfg.Ports, cfg.VPN, cfg.ConnectedOnly = "localhost", "1", true, true
	base := fakeExec("1")
	exec := func(ctx context.Context, name string, args ...string) (execx.Result, error) {
		if name != "nmap" {
			return base(ctx, name, args...)
		}
		xml := `<nmaprun><host></host></nmaprun>`
		if args[0] == "-sU" {
			xml = `<nmaprun><host><ports><port protocol="udp" portid="500"><state state="open" reason="udp-response"/></port></ports></host></nmaprun>`
		}
		for i, a := range args {
			if a == "-oX" {
				return execx.Result{}, os.WriteFile(args[i+1], []byte(xml), 0o600)
			}
		}
		return execx.Result{}, errors.New("no -oX")
	}
	out, err := (&Runner{Cfg: cfg, Exec: exec}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 1 || out.Results[0].Connected || len(out.Results[0].VPN.Open()) != 1 {
		t.Fatalf("results = %+v", out.Results)
	}
	if hs := out.PrioritizationHint; len(hs) != 1 || hs[0].Category != "vpn" {
		t.Errorf("hints = %+v", hs)
	}
	if on, _ := out.ToolMetadata.FeaturesEnabled.Get("vpn"); !on {
		t.Error("features_enabled should list vpn")
	}
	// Checkpoints from before --vpn existed must still match when it is off.
	off := config.Default()
	if _, ok := checkpointOptions(&off, nil)["vpn"]; ok || checkpointOptions(&cfg, nil)["vpn"] != "true" {
		t.Error("vpn should be a checkpoint option only when on")
	}
}

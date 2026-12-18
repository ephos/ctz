package zap

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctz/internal/config"
	"ctz/internal/execx"
)

func TestAlertsFromReport(t *testing.T) {
	const rep = `{"@version":"2.15","site":[{"alerts":[{"pluginid":"10020","alert":"X-Frame-Options Header Not Set","riskdesc":"Medium (Medium)","confidence":"Medium","instances":[{"uri":"a"},{"uri":"b"}]}]}]}`
	var m map[string]any
	if err := json.Unmarshal([]byte(rep), &m); err != nil {
		t.Fatal(err)
	}
	alerts := AlertsFromReport(m, "https://h")
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d", len(alerts))
	}
	a := alerts[0]
	if a.PluginID != "10020" || a.InstancesCount != 2 || a.Risk != "Medium (Medium)" || a.Target != "https://h" {
		t.Errorf("alert = %+v", a)
	}
	// A single site object (not a list) is also accepted.
	m["site"] = m["site"].([]any)[0]
	if got := AlertsFromReport(m, "t"); len(got) != 1 {
		t.Errorf("single-site report: %d alerts", len(got))
	}
}

func TestWorkDirIsNotReachableByOtherUsers(t *testing.T) {
	cfg := config.Default()
	cfg.Zap = true
	var parentMode, dirMode os.FileMode
	run := func(_ context.Context, _ string, args ...string) (execx.Result, error) {
		for i, a := range args {
			if a == "-v" {
				dir := strings.TrimSuffix(args[i+1], ":/zap/wrk/:rw")
				if st, err := os.Stat(dir); err == nil {
					dirMode = st.Mode().Perm()
				}
				if st, err := os.Stat(filepath.Dir(dir)); err == nil {
					parentMode = st.Mode().Perm()
				}
			}
		}
		return execx.Result{}, nil
	}
	runOne(context.Background(), run, &cfg, "https://a.example.com", 1)
	if parentMode != 0o700 || dirMode != 0o777 {
		t.Errorf("parent mode = %v (want 0700), mounted dir mode = %v (want 0777)", parentMode, dirMode)
	}
}

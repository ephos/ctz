package nuclei

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ctz/internal/config"
	"ctz/internal/execx"
)

func TestRunHeadlessAndBundledTemplates(t *testing.T) {
	for _, headless := range []bool{false, true} {
		cfg := config.Default()
		cfg.Nuclei, cfg.NucleiHeadless, cfg.NucleiTemplates = true, headless, config.OptimizelyTemplates
		want := 120 * time.Second
		if headless {
			want = 300 * time.Second
		}
		fake := func(ctx context.Context, _ string, args ...string) (execx.Result, error) {
			if slices.Contains(args, "-headless") != headless {
				t.Errorf("headless=%v: args %v", headless, args)
			}
			deadline, _ := ctx.Deadline()
			if left := time.Until(deadline); left > want || left < want-10*time.Second {
				t.Errorf("headless=%v: timeout %v, want %v", headless, left, want)
			}
			i := slices.Index(args, "-t")
			if i < 0 {
				t.Fatalf("no -t in %v", args)
			}
			files, _ := filepath.Glob(filepath.Join(args[i+1], "*.yaml"))
			if len(files) != 5 {
				t.Errorf("want 5 bundled templates, got %v", files)
			}
			for _, f := range files {
				b, _ := os.ReadFile(f)
				if !strings.HasPrefix(string(b), "id: "+strings.TrimSuffix(filepath.Base(f), ".yaml")+"\n") {
					t.Errorf("%s: id does not match the file name", f)
				}
			}
			return execx.Result{}, nil
		}
		res := Run(context.Background(), fake, &cfg, t.TempDir(), []string{"https://example.test"}, func(string, ...any) {})
		if len(res.Errors) != 0 {
			t.Errorf("errors: %v", res.Errors)
		}
	}
}

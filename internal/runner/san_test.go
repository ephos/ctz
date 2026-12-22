package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"ctz/internal/config"
	"ctz/internal/execx"
	"ctz/internal/model"
)

// sanServer serves TLS with a certificate listing names.
func sanServer(t *testing.T, names ...string) (port string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(90 * 24 * time.Hour), DNSNames: names, IPAddresses: []net.IP{net.ParseIP("10.0.0.5")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return u.Port()
}

func TestCertificateSANsAreScanned(t *testing.T) {
	port := sanServer(t, "localhost", "New.localhost", "new.localhost", "*.localhost", "-bad.localhost", "someone-else.org")
	cfg := config.Default()
	cfg.Domain, cfg.OutJSON, cfg.OutDir = "localhost", true, t.TempDir()
	cfg.Concurrency = 4

	var mu sync.Mutex
	var scanned []string
	run := func(cfg config.Config) *model.Output {
		t.Helper()
		scanned = nil
		fake := fakeExec(port)
		r := &Runner{Cfg: cfg, Resolve: func(context.Context, string) string { return "127.0.0.1" },
			Exec: func(ctx context.Context, name string, args ...string) (execx.Result, error) {
				if name == "nmap" {
					mu.Lock()
					scanned = append(scanned, args[len(args)-1])
					mu.Unlock()
				}
				return fake(ctx, name, args...)
			}}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := r.Run(ctx) // the checkpoint is left in place for the resume below
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	check := func(out *model.Output) {
		t.Helper()
		if len(out.Results) != 2 {
			t.Fatalf("results: %+v", out.Results)
		}
		root, san := out.Results[0], out.Results[1]
		if root.Target != "localhost" || root.DiscoveredFrom != "" || root.DiscoveredVia != "" {
			t.Errorf("root: %q from %q via %q", root.Target, root.DiscoveredFrom, root.DiscoveredVia)
		}
		if san.Target != "new.localhost" || san.DiscoveredFrom != "localhost" || san.DiscoveredVia != model.ViaSAN {
			t.Errorf("SAN: %q from %q via %q", san.Target, san.DiscoveredFrom, san.DiscoveredVia)
		}
		want := []model.SANFinding{{Name: "someone-else.org", Kind: model.SANUnrelated}, {Name: "10.0.0.5", Kind: model.SANInternal}}
		if got := root.TLSCertificates[0].SANFindings; !slices.Equal(got, want) {
			t.Errorf("SAN findings = %v, want %v", got, want)
		}
	}
	check(run(cfg))
	if len(scanned) != 2 {
		t.Errorf("each host should be scanned once, and no other domain: %v", scanned)
	}

	cfg.Resume = true
	check(run(cfg))
	if len(scanned) != 0 {
		t.Errorf("resume scanned finished targets again: %v", scanned)
	}

	cfg.Resume, cfg.Restart, cfg.SkipSANs = false, true, true
	if out := run(cfg); len(out.Results) != 1 || len(out.Results[0].TLSCertificates[0].SANFindings) == 0 {
		t.Errorf("--skip-sans should scan only the zone, and still report odd names: %+v", out.Results)
	}
}

func TestQueueWaitsForActiveTargets(t *testing.T) {
	q := newTargetQueue()
	q.push([]job{{target: "a"}})
	q.close()
	q.pop()
	got := make(chan job, 1)
	go func() { j, _ := q.pop(); got <- j }()
	select {
	case j := <-got:
		t.Fatalf("pop returned %v while a target that may add more was still active", j)
	case <-time.After(50 * time.Millisecond):
	}
	q.push([]job{{target: "b"}})
	q.finish()
	if j := <-got; j.target != "b" {
		t.Errorf("got %v", j)
	}
	q.finish()
	if _, ok := q.pop(); ok {
		t.Error("queue should have ended")
	}
}

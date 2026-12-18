// Package runner orchestrates a full scan and reports progress as events.
package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctz/internal/config"
	"ctz/internal/enum"
	"ctz/internal/execx"
	"ctz/internal/hints"
	"ctz/internal/httpev"
	"ctz/internal/ipinfo"
	"ctz/internal/model"
	"ctz/internal/nuclei"
	"ctz/internal/registration"
	"ctz/internal/scan"
	"ctz/internal/tlsinfo"
	"ctz/internal/waf"
	"ctz/internal/zap"
)

// Level classifies an event for display.
type Level int

const (
	// Info is a normal progress message ([+]).
	Info Level = iota
	// Warn is a warning ([!]).
	Warn
)

// Event is a progress notification emitted during a run.
type Event struct {
	Level Level
	Msg   string
	// Index/Total are set (>0) when the event reports target progress.
	Index, Total int
	Target       string
	// Stage names the step now running for Target; Partial holds what has
	// been learned about Target so far. Both are set only on stage events.
	Stage   string
	Partial *model.TargetResult
	// Done is set when Target has finished; Hints is a snapshot of every
	// prioritization hint collected so far, so the UI can show a finished
	// target's hints before the run completes.
	Done  *model.TargetResult
	Hints []model.Hint
	// Finished is set once per target when all work on it has ended, whether
	// or not it was kept in the results.
	Finished bool
	// Queued (>0) is how many targets are known so far. It is sent each time a
	// zone's targets are released for scanning; Enumerating says whether later
	// zones may still add more.
	Queued      int
	Enumerating bool
	// Zone is the zone a target belongs to, on the events that start and
	// finish a target. ZoneReady is sent once per zone when its enumeration
	// ends, with the number of targets it added (ZoneTargets, which leaves out
	// targets an earlier zone already found) and the number of zones (Zones).
	// Zones is also sent on its own at the start of the run.
	Zone        string
	ZoneReady   bool
	ZoneTargets int
	Zones       int
}

// emit delivers one event at a time, so Emit never runs concurrently.
func (r *Runner) emit(e Event) {
	if r.Emit == nil {
		return
	}
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	r.Emit(e)
}

func (r *Runner) done(tr model.TargetResult, hc *hints.Collector) {
	r.emit(Event{Target: tr.Target, Done: &tr, Hints: hc.Sorted()})
}

// Stages lists the per-target steps in the order they run.
var Stages = []string{"Resolve DNS", "Port scan", "TLS certificates", "WAF detection", "HTTP evidence", "IP info"}

func (r *Runner) stage(target, stage string, partial model.TargetResult) {
	r.emit(Event{Target: target, Stage: stage, Partial: &partial})
}

// Runner executes scans.
type Runner struct {
	Cfg    config.Config
	Exec   execx.Runner
	Emit   func(Event)
	APIKey string // ipinfo key; defaults to $IPINFO_API_KEY

	// Resolve looks a hostname up; nil means scan.Resolve.
	Resolve func(ctx context.Context, hostname string) string

	emitMu sync.Mutex
}

// New returns a Runner using the real command executor.
func New(cfg config.Config, emit func(Event)) *Runner {
	return &Runner{Cfg: cfg, Exec: execx.Run, Emit: emit, APIKey: strings.TrimSpace(os.Getenv("IPINFO_API_KEY"))}
}

func (r *Runner) info(format string, a ...any) {
	r.emit(Event{Level: Info, Msg: fmt.Sprintf(format, a...)})
}

func (r *Runner) warn(format string, a ...any) {
	r.emit(Event{Level: Warn, Msg: fmt.Sprintf(format, a...)})
}

func (r *Runner) sleep(ctx context.Context) {
	if r.Cfg.RateDelay <= 0 {
		return
	}
	select {
	case <-time.After(time.Duration(r.Cfg.RateDelay * float64(time.Second))):
	case <-ctx.Done():
	}
}

// Run performs the scan described by the Runner's Config.
func (r *Runner) Run(ctx context.Context) (*model.Output, error) {
	cfg := &r.Cfg
	var ipc *ipinfo.Client
	if cfg.IPInfo {
		if cfg.IPInfoKey != "" {
			r.APIKey = cfg.IPInfoKey
		}
		if r.APIKey == "" {
			r.warn("--ipinfo requested but no ipinfo API key is set; ipinfo JSON will be omitted.")
			cfg.IPInfo = false
		} else {
			ipc = ipinfo.New(r.APIKey)
		}
	}

	work, err := os.MkdirTemp("", "ctz-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	domains, err := enum.LoadDomains(cfg)
	if err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("no domains found in domains file: %s", cfg.DomainsFile)
	}
	r.info("Loaded %d DNS zone(s).", len(domains))
	r.emit(Event{Zones: len(domains)}) // known before any zone is enumerated

	hc := &hints.Collector{}
	// Redirects that leave the scanned zones are recorded, never followed: the
	// answer from another site is not evidence about the target, and requesting
	// it would take the scan out of scope (or into the operator's own network).
	client := httpev.ScopedClient(time.Duration(cfg.HTTPTimeout)*time.Second, domains)

	// Targets are scanned by a pool of workers fed from a queue. A zone's
	// targets are queued as soon as that zone has been enumerated, so they are
	// scanned while later zones are still being enumerated. Enumeration of a
	// zone always finishes before any of its targets is scanned, so scan
	// traffic cannot disturb that zone's own enumeration.
	sctx, stopScans := context.WithCancel(ctx)
	defer stopScans()
	queue := newTargetQueue()
	defer context.AfterFunc(sctx, queue.abort)()
	scanner := &targetScan{r: r, ctx: sctx, hc: hc, client: client, work: work, ipc: ipc}
	var (
		mu       sync.Mutex
		outcomes []outcome
		wg       sync.WaitGroup
	)
	for w := 0; w < max(1, cfg.Concurrency); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j, ok := queue.pop()
				if !ok {
					return
				}
				o := scanner.scan(j)
				mu.Lock()
				outcomes = append(outcomes, o)
				mu.Unlock()
			}
		}()
	}
	// fail stops the scans already running and reports an enumeration error.
	fail := func(err error) (*model.Output, error) {
		stopScans()
		wg.Wait()
		return nil, err
	}
	// release queues a zone's targets, leaving out those an earlier zone
	// already found. Targets stay in zone order, sorted within each zone.
	seen := map[string]bool{}
	var held []job // with EnumerateFirst: everything, queued after the last zone
	release := func(zone string, found []string, more bool) {
		var fresh []job
		for _, t := range found {
			if !seen[t] {
				seen[t] = true
				fresh = append(fresh, job{target: t, zone: zone})
			}
		}
		r.emit(Event{ZoneReady: true, Zone: zone, ZoneTargets: len(fresh), Zones: len(domains)})
		if cfg.EnumerateFirst && more {
			held = append(held, fresh...)
			return
		}
		fresh = append(held, fresh...)
		held = nil
		if len(fresh) > 0 && scanner.known.Load() == 0 {
			r.info("Testing connectivity...")
		}
		known := int(scanner.known.Add(int32(len(fresh))))
		r.emit(Event{Queued: known, Enumerating: more})
		queue.push(fresh)
	}

	for i, root := range domains {
		set := map[string]bool{root: true}

		r.info("Running passive enumeration for %s...", root)
		subs, err := enum.Subfinder(ctx, r.Exec, work, root)
		if err != nil {
			return fail(fmt.Errorf("subfinder failed for %s", root))
		}
		r.info("Passive enumeration found %d target(s) for %s.", len(subs), root)
		addAll(set, subs)

		if cfg.Wordlist != "" {
			r.info("Running active DNS enumeration for %s...", root)
			found, err := enum.Dnsx(ctx, r.Exec, cfg, work, root)
			if err != nil {
				return fail(fmt.Errorf("dnsx failed for %s", root))
			}
			r.info("Active DNS enumeration found %d target(s) for %s.", len(found), root)
			addAll(set, found)
		}
		if cfg.Vhosts {
			r.info("Running vhost enumeration for %s...", root)
			found, warning := enum.Gobuster(ctx, r.Exec, cfg, work, root)
			if warning != "" {
				r.warn("Vhost enumeration failed for %s; continuing. %s", root, warning)
			} else {
				r.info("Vhost enumeration found %d target(s) for %s.", len(found), root)
			}
			addAll(set, found)
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		r.info("Found %d unique targets for %s.", len(set), root)
		release(root, keys(set), i < len(domains)-1)
	}
	if len(seen) == 0 {
		return fail(errors.New("no targets found"))
	}
	r.info("Found %d unique targets.", len(seen))
	queue.close()
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make([]model.TargetResult, 0, len(outcomes))
	excluded := 0 // targets left out by ConnectedOnly
	var httpURLs []string
	for _, o := range outcomes {
		httpURLs = append(httpURLs, o.urls...)
		if o.keep {
			results = append(results, o.tr)
		} else {
			excluded++
		}
	}
	sort.SliceStable(results, func(i, j int) bool { return results[i].Target < results[j].Target })

	nr := nuclei.Run(ctx, r.Exec, cfg, work, httpURLs, r.info)
	hc.Nuclei(nr.Findings)
	zr := zap.Run(ctx, r.Exec, cfg, httpURLs, hc, func() { r.sleep(ctx) }, r.info)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := &model.Output{
		SourceIP:           scan.SourceIP(),
		RunDatetime:        time.Now().Format("1/2/2006 3:04 PM MST"),
		Results:            results,
		Nuclei:             nr,
		Zap:                zr,
		PrioritizationHint: hc.Sorted(),
		ToolMetadata:       toolMetadata(cfg, excluded),
	}
	reg := registration.New(r.Exec)
	if len(domains) == 1 {
		out.Domain = domains[0]
		if cfg.Whois {
			v := reg.Lookup(ctx, domains[0])
			out.Registration = &v
		}
	} else {
		out.Domains = domains
		if cfg.Whois {
			out.Registrations = map[string]model.Registration{}
			for _, d := range domains {
				out.Registrations[d] = reg.Lookup(ctx, d)
			}
		}
	}
	return out, nil
}

// outcome is what scanning one target produced.
type outcome struct {
	tr   model.TargetResult
	urls []string // HTTP(S) endpoints found, for nuclei and ZAP
	keep bool     // false when ConnectedOnly leaves the target out
}

// targetScan holds what the per-target workers share.
type targetScan struct {
	r       *Runner
	ctx     context.Context
	hc      *hints.Collector
	client  *http.Client
	work    string
	ipc     *ipinfo.Client
	known   atomic.Int32 // targets queued so far; grows while zones are enumerated
	started atomic.Int32
}

// targetQueue hands targets to the scan workers. It is unbounded, so queuing a
// zone's targets never holds up the enumeration of the next zone.
type targetQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []job
	closed bool
}

// job is one target to scan and the zone whose enumeration produced it.
type job struct{ target, zone string }

func newTargetQueue() *targetQueue {
	q := &targetQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push adds targets to the end of the queue.
func (q *targetQueue) push(targets []job) {
	q.mu.Lock()
	if !q.closed {
		q.items = append(q.items, targets...)
	}
	q.mu.Unlock()
	q.cond.Broadcast()
}

// close marks the end of the targets; workers drain what is queued, then stop.
func (q *targetQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}

// abort drops what is queued and stops the workers after their current target.
func (q *targetQueue) abort() {
	q.mu.Lock()
	q.closed, q.items = true, nil
	q.mu.Unlock()
	q.cond.Broadcast()
}

// pop waits for the next target; ok is false when there will be no more.
func (q *targetQueue) pop() (next job, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return job{}, false
	}
	next, q.items = q.items[0], q.items[1:]
	return next, true
}

// scan runs every per-target stage for one hostname. It is safe to call from
// several goroutines.
func (s *targetScan) scan(j job) (o outcome) {
	r, ctx, cfg, hc, target := s.r, s.ctx, &s.r.Cfg, s.hc, j.target
	if ctx.Err() != nil {
		return o
	}
	n, total := int(s.started.Add(1)), int(s.known.Load())
	r.emit(Event{Level: Info, Msg: fmt.Sprintf("[%d/%d] Testing %s", n, total, target), Index: n, Total: total, Target: target, Zone: j.zone})
	defer func() { r.emit(Event{Target: target, Zone: j.zone, Finished: true}) }()

	r.stage(target, Stages[0], model.TargetResult{Target: target})
	resolve := r.Resolve
	if resolve == nil {
		resolve = scan.Resolve
	}
	ip := resolve(ctx, target)
	if ip == "" {
		if cfg.ConnectedOnly {
			return o
		}
		o.tr = model.TargetResult{
			Target: target, Ports: []int{}, Services: []model.Service{}, TLSCertificates: []model.TLSCertificate{},
			WAF: waf.Default(), HTTP: model.HTTPResult{Endpoints: []model.HTTPEndpoint{}},
			NSE: []model.NSEEntry{}, HostNSE: []model.HostNSE{},
		}
		o.keep = true
		r.done(o.tr, hc)
		return o
	}
	part := model.TargetResult{Target: target, IPAddress: ip, Resolved: true}
	r.stage(target, Stages[1], part)
	nm := scan.Host(ctx, r.Exec, cfg, s.work, target)
	part.Ports, part.Services, part.Connected = nm.OpenPorts, nm.Services, len(nm.OpenPorts) > 0
	part.ScanErrors = nm.Errors
	for _, e := range nm.Errors {
		r.warn("%s: %s", target, e)
	}
	r.stage(target, Stages[2], part)
	certs := tlsinfo.Scan(ctx, target, nm.OpenPorts)
	part.TLSCertificates = certs
	r.stage(target, Stages[3], part)
	w := waf.Scan(ctx, r.Exec, cfg, target, nm.OpenPorts)
	part.WAF = w
	cands := httpev.Candidates(target, nm.OpenPorts, nm.Services)
	for _, c := range cands {
		o.urls = append(o.urls, c.URL)
	}
	httpRes := model.HTTPResult{Endpoints: []model.HTTPEndpoint{}}
	if cfg.HTTPEvidence {
		httpRes.Checked = true
		part.HTTP = httpRes
		r.stage(target, Stages[4], part)
		for _, c := range cands {
			r.sleep(ctx)
			ep := httpev.Fetch(ctx, s.client, c, httpev.Checks{Node2Shell: cfg.Node2Shell, NemesIIS: cfg.NemesIIS})
			hc.HTTP(ep)
			httpRes.Endpoints = append(httpRes.Endpoints, ep)
			part.HTTP = httpRes
			r.stage(target, Stages[4], part)
		}
	}
	r.stage(target, Stages[5], part)
	hc.Exposure(target, nm.OpenPorts)
	if cfg.ServiceVersion {
		hc.ServiceVersion(target, nm.Services)
	}
	hc.TLS(target, certs)
	o.tr = model.TargetResult{
		Target: target, IPAddress: ip, Resolved: true, Connected: len(nm.OpenPorts) > 0,
		Ports: nm.OpenPorts, Services: nm.Services, TLSCertificates: certs, WAF: w, HTTP: httpRes,
		NSE: nm.NSE, HostNSE: nm.HostNSE, ScanErrors: nm.Errors,
		WebServer: httpev.WebServer(cands, httpRes.Endpoints),
	}
	if cfg.ConnectedOnly && !o.tr.Connected {
		r.sleep(ctx)
		return o
	}
	if info := s.ipc.Lookup(ctx, ip); info != nil {
		o.tr.IPInfo = info
	}
	o.keep = true
	r.done(o.tr, hc)
	r.sleep(ctx)
	return o
}

func toolMetadata(cfg *config.Config, excluded int) model.ToolMetadata {
	feat := model.NewOrdered[bool]()
	feat.Set("node2shell", cfg.Node2Shell)
	feat.Set("nemesiis", cfg.NemesIIS)
	feat.Set("service_version", cfg.ServiceVersion)
	feat.Set("nse", cfg.NSE)
	feat.Set("http_evidence", cfg.HTTPEvidence)
	feat.Set("nuclei", cfg.Nuclei)
	feat.Set("zap", cfg.Zap)
	opt := model.ToolOptions{HTTPTimeout: cfg.HTTPTimeout, NucleiTemplates: model.Str(cfg.NucleiTemplates), NucleiHeadless: cfg.NucleiHeadless, RateDelay: cfg.RateDelay, ConnectedOnly: cfg.ConnectedOnly, Concurrency: max(1, cfg.Concurrency)}
	if cfg.NSE {
		opt.NSEScripts = &cfg.NSEScripts
	}
	if cfg.Nuclei {
		opt.NucleiSeverities = &cfg.NucleiSeverities
	}
	if cfg.Zap {
		opt.ZapImage = &cfg.ZapImage
		opt.ZapSpiderMinutes = &cfg.ZapSpiderMinutes
		opt.ZapTimeoutMin = &cfg.ZapTimeoutMinutes
		opt.ZapMaxEndpoints = &cfg.ZapMaxEndpoints
	}
	var left *int
	if cfg.ConnectedOnly {
		left = &excluded
	}
	return model.ToolMetadata{
		SchemaVersion: "2.0", FeaturesEnabled: feat, Options: opt, ExcludedTargets: left,
		Notes: []string{
			"Nuclei findings are hypotheses requiring analyst validation.",
			"OWASP ZAP baseline findings are passive-scan evidence requiring validation.",
			"Prioritization hints are advisory and do not replace analyst judgment.",
		},
	}
}

func addAll(set map[string]bool, items []string) {
	for _, i := range items {
		set[i] = true
	}
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

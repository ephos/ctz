// Package runner orchestrates a full scan and reports progress as events.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctz/internal/checkpoint"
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
	// or not it was kept in the results. Restored is also set when the target
	// was not scanned in this run: its outcome came from the checkpoint.
	Finished bool
	Restored bool
	// Queued (>0) is how many targets are known so far. It is sent each time a
	// zone's targets are released for scanning; Enumerating says whether later
	// zones may still add more.
	Queued      int
	Enumerating bool
	// Zone is the zone a target belongs to, on the events that start and
	// finish a target. ZoneReady is sent once per zone when its enumeration
	// ends, with the number of targets it added (ZoneTargets, which leaves out
	// targets an earlier zone already found) and the number of zones (Zones).
	// It is sent again with a higher ZoneTargets when certificates add to it.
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

// maxSANTargets caps how many targets certificates may add to one scan. A server
// that makes up a new certificate for every name would otherwise never end it.
const maxSANTargets = 500

// Stages lists the per-target steps in the order they run.
var Stages = []string{"Resolve DNS", "Port scan", "VPN ports", "TLS certificates", "WAF detection", "HTTP evidence", "IP info"}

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
	cp     *checkpoint.File // nil when the run keeps no checkpoint
	cpWarn sync.Once
}

// CheckpointPath is where this run's checkpoint is kept, or "" when it keeps
// none. After Run fails, the file there holds the targets that had finished.
func (r *Runner) CheckpointPath() string { return r.cp.Path() }

// FinishCheckpoint deletes the checkpoint. Call it once the results Run
// returned are safe, that is, after they have been written out.
func (r *Runner) FinishCheckpoint() error { return r.cp.Remove() }

// openCheckpoint starts or continues the checkpoint, when the run keeps one.
func (r *Runner) openCheckpoint(domains []string) (*checkpoint.File, error) {
	cfg := &r.Cfg
	mode := checkpoint.Fresh
	switch {
	case cfg.Resume:
		mode = checkpoint.Resume
	case cfg.Restart:
		mode = checkpoint.Restart
	}
	if !cfg.OutJSON && !cfg.Resume {
		if cfg.Restart {
			if err := os.Remove(checkpoint.Path(cfg.OutDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		return nil, nil
	}
	cp, err := checkpoint.Open(cfg.OutDir, checkpointOptions(cfg, domains), mode)
	if err != nil {
		return nil, err
	}
	// Keep the options with the checkpoint, so "--resume" alone can continue
	// the scan. The ipinfo key is never part of this (see config.Config).
	saved := *cfg
	saved.Resume, saved.Restart, saved.OutDir = false, false, ""
	if saved.DomainsFile != "" {
		if abs, err := filepath.Abs(saved.DomainsFile); err == nil {
			saved.DomainsFile = abs
		}
	}
	if raw, err := json.Marshal(saved); err == nil {
		r.checkpointed(cp.SaveConfig(raw))
	}
	return cp, nil
}

// checkpointOptions names every setting that changes which targets are found
// or what a target's result holds. A checkpoint is resumed only if all match.
// Settings for the steps that run after the targets (nuclei, ZAP, whois), and
// for pacing, are left out: they may differ between the two runs.
func checkpointOptions(cfg *config.Config, domains []string) map[string]string {
	opts := map[string]string{
		"zones":           strings.Join(domains, ","),
		"ports":           cfg.Ports,
		"wordlist":        cfg.Wordlist,
		"resolvers":       cfg.Resolvers,
		"vhosts":          fmt.Sprint(cfg.Vhosts),
		"vhost_wordlist":  cfg.VhostWordlist,
		"vhost_scheme":    cfg.VhostScheme,
		"vhost_url":       cfg.VhostURL,
		"waf":             fmt.Sprint(cfg.WAF),
		"ipinfo":          fmt.Sprint(cfg.IPInfo),
		"service_version": fmt.Sprint(cfg.ServiceVersion),
		"nse":             fmt.Sprint(cfg.NSE),
		"nse_scripts":     cfg.NSEScripts,
		"http_evidence":   fmt.Sprint(cfg.HTTPEvidence),
		"http_timeout":    fmt.Sprint(cfg.HTTPTimeout),
		"node2shell":      fmt.Sprint(cfg.Node2Shell),
		"nemesiis":        fmt.Sprint(cfg.NemesIIS),
		"connected_only":  fmt.Sprint(cfg.ConnectedOnly),
	}
	if cfg.SkipSANs { // likewise
		opts["skip_sans"] = "true"
	}
	if cfg.VPN { // recorded only when on, so checkpoints made before it existed still match
		opts["vpn"] = "true"
	}
	return opts
}

// SavedConfig returns the options of the unfinished scan whose checkpoint is in
// dir, so a resume can use them without their being given again. ok is false
// when there is no checkpoint. complete is false for a checkpoint that records
// only the options that shape a target's result: then the zones file, the
// nuclei, ZAP and whois options and the pacing options are not known, and
// saving the results is assumed.
func SavedConfig(dir string) (cfg config.Config, complete, ok bool, err error) {
	raw, opts, ok, err := checkpoint.SavedConfig(dir)
	if err != nil || !ok {
		return cfg, false, false, err
	}
	cfg = config.Default()
	if raw != nil {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, false, false, fmt.Errorf("the options saved in %s cannot be read: %v", checkpoint.Path(dir), err)
		}
		return cfg, true, true, nil
	}
	on := func(name string) bool { return opts[name] == "true" }
	if zones := strings.Split(opts["zones"], ","); len(zones) == 1 {
		cfg.Domain = zones[0]
	}
	cfg.Ports, cfg.Wordlist, cfg.Resolvers = opts["ports"], opts["wordlist"], opts["resolvers"]
	cfg.Vhosts, cfg.VhostWordlist, cfg.VhostScheme, cfg.VhostURL = on("vhosts"), opts["vhost_wordlist"], opts["vhost_scheme"], opts["vhost_url"]
	cfg.WAF, cfg.IPInfo, cfg.ServiceVersion = on("waf"), on("ipinfo"), on("service_version")
	cfg.NSE, cfg.NSEScripts = on("nse"), opts["nse_scripts"]
	cfg.HTTPEvidence, cfg.Node2Shell, cfg.NemesIIS = on("http_evidence"), on("node2shell"), on("nemesiis")
	cfg.VPN, cfg.SkipSANs = on("vpn"), on("skip_sans")
	if n, err := strconv.Atoi(opts["http_timeout"]); err == nil {
		cfg.HTTPTimeout = n
	}
	cfg.ConnectedOnly = on("connected_only")
	cfg.OutJSON = true // not recorded; writing the file is the safe assumption
	return cfg, false, true, nil
}

// checkpointed reports a failure to write the checkpoint, once: the scan goes
// on, but what it finishes from here on may not be resumable.
func (r *Runner) checkpointed(err error) {
	if err != nil {
		r.cpWarn.Do(func() {
			r.warn("The checkpoint could not be written (%v); targets finished from now on may be scanned again after a resume.", err)
		})
	}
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

	cp, err := r.openCheckpoint(domains)
	if err != nil {
		return nil, err
	}
	r.cp = cp
	defer cp.Close() // the file stays; FinishCheckpoint deletes it
	if n := cp.Restored(); n > 0 {
		r.info("Resuming the scan started %s: %d target(s) already finished.", cp.Started().Format("2006-01-02 15:04"), n)
	}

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
	scanner := &targetScan{r: r, ctx: sctx, hc: hc, client: client, work: work, ipc: ipc, domains: domains}
	var (
		mu       sync.Mutex
		outcomes []outcome
		wg       sync.WaitGroup
		sanWarn  sync.Once
	)
	// fail stops the scans already running and reports an enumeration error.
	fail := func(err error) (*model.Output, error) {
		stopScans()
		wg.Wait()
		return nil, err
	}
	// What follows is shared by the enumeration loop and the workers, which add
	// the names they find on certificates. tmu guards it.
	var (
		tmu         sync.Mutex
		seen        = map[string]bool{}
		held        []job                // with EnumerateFirst: everything, queued after the last zone
		enumerating = true               // later zones may still add targets
		zoneSize    = map[string]int{}   // targets of each zone released so far
		pending     = map[string][]job{} // names on certificates in zones not enumerated yet
		sanTargets  int
	)
	// claim returns the jobs whose target is new, and marks them seen.
	claim := func(jobs []job) (fresh []job) {
		for _, j := range jobs {
			if !seen[j.target] {
				seen[j.target] = true
				fresh = append(fresh, j)
			}
		}
		return fresh
	}
	capped := func() {
		sanWarn.Do(func() {
			r.warn("Certificates revealed more than %d new hostnames; the rest are listed on their certificates but not scanned.", maxSANTargets)
		})
	}
	var discover func(j job, certs []model.TLSCertificate)
	// admit counts new targets and queues them, except those the checkpoint
	// already holds: their recorded outcome is used as if they had just
	// finished. tmu is held.
	admit := func(fresh []job) {
		known := int(scanner.known.Add(int32(len(fresh))))
		r.emit(Event{Queued: known, Enumerating: enumerating})
		todo, restored := make([]job, 0, len(fresh)), 0
		for _, j := range fresh {
			t, ok := cp.Target(j.target)
			if !ok {
				todo = append(todo, j)
				continue
			}
			if t.Result.DiscoveredFrom == "" { // from before this was recorded
				t.Result.DiscoveredFrom, t.Result.DiscoveredVia = j.from, j.via
			}
			restored++
			scanner.started.Add(1)
			mu.Lock()
			outcomes = append(outcomes, outcome{tr: t.Result, urls: t.URLs, keep: t.Keep, hints: t.Hints})
			mu.Unlock()
			hc.Merge(t.Hints)
			discover(j, t.Result.TLSCertificates)
			if t.Keep {
				r.done(t.Result, hc)
			}
			r.emit(Event{Target: j.target, Zone: j.zone, Finished: true, Restored: true})
		}
		if restored > 0 {
			scanner.restored.Add(int32(restored))
			r.info("Restored %d finished target(s) from the checkpoint.", restored)
		}
		queue.push(todo)
	}
	// discover queues the new hostnames on a target's certificates. Only names
	// inside the supplied zones are scanned: a certificate can list anyone's
	// domains. A name in a zone still to be enumerated waits for that zone, so
	// scan traffic cannot disturb its enumeration. tmu is held.
	discover = func(j job, certs []model.TLSCertificate) {
		if cfg.SkipSANs {
			return
		}
		var fresh []job
		for _, c := range certs {
			for _, name := range c.SubjectAlternativeNames {
				name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
				zone := zoneOf(name, domains)
				if zone == "" || seen[name] || !enum.ValidHostname(name) { // a wildcard is not a hostname
					continue
				}
				found := []job{{target: name, zone: zone, from: j.target, via: model.ViaSAN}}
				if _, released := zoneSize[zone]; !released {
					pending[zone] = append(pending[zone], found...)
					continue
				}
				if sanTargets >= maxSANTargets {
					capped()
					continue
				}
				sanTargets++
				zoneSize[zone]++
				fresh = append(fresh, claim(found)...)
			}
		}
		if len(fresh) == 0 {
			return
		}
		r.info("Certificates on %s revealed %d new target(s).", j.target, len(fresh))
		grown := map[string]bool{}
		for _, f := range fresh {
			if !grown[f.zone] {
				grown[f.zone] = true
				r.emit(Event{ZoneReady: true, Zone: f.zone, ZoneTargets: zoneSize[f.zone], Zones: len(domains)})
			}
		}
		admit(fresh)
	}
	scanner.discover = func(j job, certs []model.TLSCertificate) {
		tmu.Lock()
		defer tmu.Unlock()
		discover(j, certs)
	}
	// release queues a zone's targets, leaving out those an earlier zone
	// already found. Targets stay in zone order, sorted within each zone.
	release := func(zone string, found []string, more bool) {
		tmu.Lock()
		defer tmu.Unlock()
		jobs := make([]job, 0, len(found))
		for _, t := range found {
			j := job{target: t, zone: zone}
			if t != zone {
				j.from, j.via = zone, model.ViaEnumeration
			}
			jobs = append(jobs, j)
		}
		fresh := claim(jobs)
		extra := claim(pending[zone])
		delete(pending, zone)
		if room := maxSANTargets - sanTargets; len(extra) > room {
			extra = extra[:room]
			capped()
		}
		sanTargets += len(extra)
		fresh = append(fresh, extra...)
		zoneSize[zone] = len(fresh)
		enumerating = more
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
		admit(fresh)
	}
	for w := 0; w < max(1, cfg.Concurrency); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j, ok := queue.pop()
				if !ok {
					return
				}
				o := scanner.scan(j) // queues what its certificates reveal
				// A scan cut short by cancellation is incomplete: leave it
				// out, so a resumed run scans that target again.
				if sctx.Err() == nil {
					r.checkpointed(cp.SaveTarget(checkpoint.Target{
						Target: j.target, Zone: j.zone, Keep: o.keep, Result: o.tr, URLs: o.urls, Hints: o.hints,
					}))
				}
				mu.Lock()
				outcomes = append(outcomes, o)
				mu.Unlock()
				queue.finish()
			}
		}()
	}

	for i, root := range domains {
		// A zone enumerated before the scan stopped is not enumerated again.
		if saved, ok := cp.Zone(root); ok {
			saved = enum.FilterValid(saved)
			r.info("Using the %d target(s) found for %s before the scan stopped.", len(saved), root)
			release(root, saved, i < len(domains)-1)
			continue
		}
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
		r.checkpointed(cp.SaveZone(root, keys(set)))
		release(root, keys(set), i < len(domains)-1)
	}
	tmu.Lock()
	total := len(seen)
	tmu.Unlock()
	if total == 0 {
		return fail(errors.New("no targets found"))
	}
	r.info("Found %d unique targets.", total)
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
	if n := int(scanner.restored.Load()); n > 0 {
		out.ToolMetadata.Resume = &model.ResumeInfo{RestoredTargets: n, FirstStarted: cp.Started().Format(time.RFC3339)}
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
	// hints are the target's own prioritization hints, kept apart so that a
	// checkpoint can restore them with the target.
	hints []model.Hint
}

// targetScan holds what the per-target workers share.
type targetScan struct {
	r       *Runner
	ctx     context.Context
	hc      *hints.Collector
	client  *http.Client
	work    string
	ipc     *ipinfo.Client
	domains []string
	// discover queues the new hostnames on a scanned target's certificates.
	discover func(j job, certs []model.TLSCertificate)
	known    atomic.Int32 // targets queued so far; grows while zones are enumerated
	started  atomic.Int32
	restored atomic.Int32 // targets taken from the checkpoint, not scanned
}

// targetQueue hands targets to the scan workers. It is unbounded, so queuing a
// zone's targets never holds up the enumeration of the next zone.
type targetQueue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	items   []job
	active  int  // handed out and not finished; each may still add targets
	closed  bool // enumeration is over
	aborted bool
}

// job is one target to scan, the zone it belongs to, and the host or zone that
// led to it (empty for a zone itself; see model.TargetResult).
type job struct{ target, zone, from, via string }

func newTargetQueue() *targetQueue {
	q := &targetQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push adds targets to the end of the queue.
func (q *targetQueue) push(targets []job) {
	q.mu.Lock()
	if !q.aborted {
		q.items = append(q.items, targets...)
	}
	q.mu.Unlock()
	q.cond.Broadcast()
}

// finish reports that a target handed out by pop is done.
func (q *targetQueue) finish() {
	q.mu.Lock()
	q.active--
	q.mu.Unlock()
	q.cond.Broadcast()
}

// close marks the end of enumeration; workers drain what is queued, and what
// the targets still being scanned add to it, then stop.
func (q *targetQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}

// abort drops what is queued and stops the workers after their current target.
func (q *targetQueue) abort() {
	q.mu.Lock()
	q.closed, q.aborted, q.items = true, true, nil
	q.mu.Unlock()
	q.cond.Broadcast()
}

// pop waits for the next target; ok is false when there will be no more.
func (q *targetQueue) pop() (next job, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.aborted && (!q.closed || q.active > 0) {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return job{}, false
	}
	next, q.items = q.items[0], q.items[1:]
	q.active++
	return next, true
}

// scan runs every per-target stage for one hostname. It is safe to call from
// several goroutines.
func (s *targetScan) scan(j job) (o outcome) {
	r, ctx, cfg, target := s.r, s.ctx, &s.r.Cfg, j.target
	if ctx.Err() != nil {
		return o
	}
	hc := &hints.Collector{} // this target's hints; added to s.hc at the end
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
			Target: target, DiscoveredFrom: j.from, DiscoveredVia: j.via, Ports: []int{}, Services: []model.Service{}, TLSCertificates: []model.TLSCertificate{},
			VPN: scan.DefaultVPN(), WAF: waf.Default(), HTTP: model.HTTPResult{Endpoints: []model.HTTPEndpoint{}},
			NSE: []model.NSEEntry{}, HostNSE: []model.HostNSE{},
		}
		o.keep = true
		r.done(o.tr, s.hc)
		return o
	}
	part := model.TargetResult{Target: target, DiscoveredFrom: j.from, DiscoveredVia: j.via, IPAddress: ip, Resolved: true}
	r.stage(target, Stages[1], part)
	nm := scan.Host(ctx, r.Exec, cfg, s.work, target)
	part.Ports, part.Services, part.Connected = nm.OpenPorts, nm.Services, len(nm.OpenPorts) > 0
	part.ScanErrors = nm.Errors
	for _, e := range nm.Errors {
		r.warn("%s: %s", target, e)
	}
	vpn := scan.DefaultVPN()
	if cfg.VPN {
		r.stage(target, Stages[2], part)
		vpn = scan.VPN(ctx, r.Exec, cfg, s.work, target)
		for _, e := range vpn.Errors {
			r.warn("%s: %s", target, e)
		}
	}
	part.VPN = vpn
	r.stage(target, Stages[3], part)
	certs := tlsinfo.Scan(ctx, target, nm.OpenPorts)
	for i := range certs {
		certs[i].SANFindings = tlsinfo.AssessNames(target, s.domains, certs[i])
	}
	part.TLSCertificates = certs
	r.stage(target, Stages[4], part)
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
		r.stage(target, Stages[5], part)
		for _, c := range cands {
			r.sleep(ctx)
			ep := httpev.Fetch(ctx, s.client, c, httpev.Checks{Node2Shell: cfg.Node2Shell, NemesIIS: cfg.NemesIIS})
			hc.HTTP(ep)
			httpRes.Endpoints = append(httpRes.Endpoints, ep)
			part.HTTP = httpRes
			r.stage(target, Stages[5], part)
		}
	}
	r.stage(target, Stages[6], part)
	hc.Exposure(target, nm.OpenPorts)
	hc.VPN(target, vpn)
	if cfg.ServiceVersion {
		hc.ServiceVersion(target, nm.Services)
	}
	hc.TLS(target, certs)
	hc.CertificateNames(target, certs)
	s.discover(j, certs)
	o.hints = hc.All()
	s.hc.Merge(o.hints)
	o.tr = model.TargetResult{
		Target: target, DiscoveredFrom: j.from, DiscoveredVia: j.via, IPAddress: ip, Resolved: true, Connected: len(nm.OpenPorts) > 0,
		Ports: nm.OpenPorts, Services: nm.Services, TLSCertificates: certs, VPN: vpn, WAF: w, HTTP: httpRes,
		NSE: nm.NSE, HostNSE: nm.HostNSE, ScanErrors: nm.Errors,
		WebServer: httpev.WebServer(cands, httpRes.Endpoints),
	}
	if cfg.ConnectedOnly && !o.tr.Connected && len(vpn.Open()) == 0 {
		r.sleep(ctx)
		return o
	}
	if info := s.ipc.Lookup(ctx, ip); info != nil {
		o.tr.IPInfo = info
	}
	o.keep = true
	r.done(o.tr, s.hc)
	r.sleep(ctx)
	return o
}

func toolMetadata(cfg *config.Config, excluded int) model.ToolMetadata {
	feat := model.NewOrdered[bool]()
	feat.Set("node2shell", cfg.Node2Shell)
	feat.Set("nemesiis", cfg.NemesIIS)
	feat.Set("php2shell", cfg.PHP2Shell || cfg.HTTPEvidence)
	feat.Set("vpn", cfg.VPN)
	feat.Set("san_scan", !cfg.SkipSANs)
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

// zoneOf is the most specific zone name belongs to, or "".
func zoneOf(name string, zones []string) string {
	best := ""
	for _, z := range zones {
		if tlsinfo.Under(name, z) && len(z) > len(best) {
			best = z
		}
	}
	return best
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

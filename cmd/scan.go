package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"ctz/internal/checkpoint"
	"ctz/internal/config"
	"ctz/internal/install"
	"ctz/internal/report"
	"ctz/internal/runner"
	"ctz/internal/sanitize"
	"ctz/internal/verify"
)

const (
	green  = "\x1b[32m"
	red    = "\x1b[31m"
	reset  = "\x1b[0m"
	infoPx = "[" + green + "+" + reset + "]"
	warnPx = "[" + red + "!" + reset + "]"
)

type scanCmd struct {
	cmd *cobra.Command
	cfg *config.Config
}

func newScanCmd() *scanCmd {
	cfg := config.Default()
	s := &scanCmd{cfg: &cfg}
	s.cmd = &cobra.Command{
		Use:   "scan",
		Short: "Run enumeration and evidence collection from the command line",
		Example: `  ctz scan --domain example.com
  ctz scan -d example.com -oj -sv -he
  ctz scan --domains-file domains.txt --wordlist wordlist.txt --outjson
  ctz scan -d example.com --ports 22,80,443 --outjson --outdir ./results`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          func(c *cobra.Command, _ []string) error { return s.run(c) },
	}
	addScanFlags(s.cmd, s.cfg)
	return s
}

// addScanFlags registers every scan option on c, bound to cfg.
func addScanFlags(c *cobra.Command, cfg *config.Config) {
	f := c.Flags()
	f.StringVarP(&cfg.Domain, "domain", "d", "", "DNS zone / root domain to enumerate")
	f.StringVar(&cfg.DomainsFile, "domains-file", "", "text file containing DNS zones to enumerate (-df)")
	f.StringVar(&cfg.Wordlist, "wordlist", "", "DNS brute-force wordlist file, or \"default\" for the embedded list; runs dnsx in addition to subfinder (-wl)")
	f.StringVarP(&cfg.Resolvers, "resolvers", "r", "", "resolver list for dnsx: comma-separated or a file")
	f.BoolVar(&cfg.Vhosts, "vhosts", false, "run vhost enumeration with the bundled wordlist (-vh)")
	f.StringVar(&cfg.VhostWordlist, "vhost-wordlist", "", "vhost wordlist; implies --vhosts (-vwl)")
	f.StringVar(&cfg.VhostScheme, "vhost-scheme", cfg.VhostScheme, "URL scheme for vhost checks: http or https (-vs)")
	f.StringVar(&cfg.VhostURL, "vhost-url", "", "base URL for vhost checks; implies --vhosts (-vu)")
	f.BoolVar(&cfg.SkipSANs, "skip-sans", false, "do not scan new hostnames found on certificates (default: scan those under the supplied domains; other domains are only reported)")
	f.BoolVar(&cfg.WAF, "waf", false, "run wafw00f against open HTTP/HTTPS endpoints (-wf)")
	f.BoolVar(&cfg.IPInfo, "ipinfo", false, "add ipinfo.io Lite data; requires IPINFO_API_KEY (-ii)")
	f.BoolVar(&cfg.Whois, "whois", false, "add RDAP/whois registration data for each zone (-wi)")
	f.BoolVar(&cfg.ServiceVersion, "service-version", false, "run nmap -sV --version-light (-sv)")
	f.BoolVar(&cfg.NSE, "nse", false, "run nmap NSE scripts")
	f.StringVar(&cfg.NSEScripts, "nse-scripts", cfg.NSEScripts, "NSE script set; implies --nse")
	f.BoolVar(&cfg.HTTPEvidence, "http-evidence", false, "collect HTTP response evidence and header assessments (-he)")
	f.BoolVar(&cfg.Node2Shell, "node2shell", false, "assess Node2Shell (CVE-2026-111497) from HTTP banners, no exploit payloads; implies --http-evidence")
	f.BoolVar(&cfg.PHP2Shell, "php2shell", false, "assess PHP2Shell (CVE-2026-109618, CVE-2026-109619) from PHP version banners, no exploit payloads; implies --http-evidence, which already runs this check")
	f.BoolVar(&cfg.NemesIIS, "nemesiis", false, "list IIS/ASP.NET servers to check for the NemesIIS (CVE-2026-142748) patch, no exploit payloads; implies --http-evidence, best with --service-version")
	f.BoolVar(&cfg.VPN, "vpn", false, "check VPN exposure: adds PPTP (TCP 1723) to the ports and probes IKE/IPsec and L2TP on UDP 500, 1701 and 4500; requires root")
	f.IntVar(&cfg.HTTPTimeout, "http-timeout", cfg.HTTPTimeout, "HTTP request timeout in seconds")
	f.BoolVar(&cfg.Nuclei, "nuclei", false, "run nuclei against discovered HTTP/HTTPS endpoints (-nu)")
	f.StringVar(&cfg.NucleiSeverities, "nuclei-severities", cfg.NucleiSeverities, "nuclei severities to include; implies --nuclei")
	f.StringVar(&cfg.NucleiTemplates, "nuclei-templates", "", "nuclei template path, or \"optimizely\" for the embedded Optimizely set; implies --nuclei")
	f.BoolVar(&cfg.NucleiHeadless, "nuclei-headless", false, "enable headless nuclei templates (requires Chrome/Chromium); implies --nuclei")
	f.BoolVar(&cfg.Zap, "zap", false, "run OWASP ZAP baseline scans through Docker (-zap)")
	f.StringVar(&cfg.ZapImage, "zap-image", cfg.ZapImage, "Docker image for ZAP baseline scans; implies --zap")
	f.IntVar(&cfg.ZapSpiderMinutes, "zap-spider-minutes", cfg.ZapSpiderMinutes, "minutes of ZAP spidering per endpoint; implies --zap")
	f.IntVar(&cfg.ZapTimeoutMinutes, "zap-timeout-minutes", cfg.ZapTimeoutMinutes, "max minutes per ZAP baseline scan; implies --zap")
	f.IntVar(&cfg.ZapMaxEndpoints, "zap-max-endpoints", cfg.ZapMaxEndpoints, "max endpoints to scan with ZAP; implies --zap")
	f.IntVar(&cfg.Concurrency, "concurrency", 1, "number of targets to scan at the same time (1-32)")
	f.BoolVar(&cfg.EnumerateFirst, "enumerate-first", false, "enumerate every zone before scanning any target (default: scan a zone's targets as soon as it is enumerated)")
	f.Float64Var(&cfg.RateDelay, "rate-delay", 0, "delay in seconds between optional evidence requests")
	f.StringVarP(&cfg.Ports, "ports", "p", cfg.Ports, "comma-separated ports to test")
	f.BoolVar(&cfg.OutJSON, "outjson", false, "save JSON output to connectivity-results-<ISO 8601 date and time>.json (-oj)")
	f.BoolVar(&cfg.Resume, "resume", false, "continue an unfinished scan from the checkpoint in the output directory; starts a new scan when there is none")
	f.BoolVar(&cfg.Restart, "restart", false, "discard the checkpoint of an unfinished scan and start again")
	f.BoolVar(&cfg.ConnectedOnly, "connected-only", false, "leave targets that did not resolve or have no open ports out of the results (-co)")
	f.StringVar(&cfg.OutDir, "outdir", "", "output directory for the JSON file (-od)")
}

// applyImplied turns on features implied by their option flags.
func applyImplied(c *cobra.Command, cfg *config.Config) {
	changed := func(names ...string) bool {
		for _, n := range names {
			if c.Flags().Changed(n) {
				return true
			}
		}
		return false
	}
	if changed("vhost-wordlist", "vhost-url") {
		cfg.Vhosts = true
	}
	if changed("nse-scripts") {
		cfg.NSE = true
	}
	if changed("nuclei-severities", "nuclei-templates") {
		cfg.Nuclei = true
	}
	if changed("zap-image", "zap-spider-minutes", "zap-timeout-minutes", "zap-max-endpoints") {
		cfg.Zap = true
	}
	cfg.ApplyImplied()
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// restoreOptions makes a resume use the options of the scan it continues, so
// they need not be given again: the options recorded in the output directory's
// checkpoint are the starting point, and every option given on this command
// line replaces the recorded one. It applies to checkpoints of TUI scans too.
func (s *scanCmd) restoreOptions(c *cobra.Command) error {
	if !s.cfg.Resume {
		return nil
	}
	path := checkpoint.Path(s.cfg.OutDir)
	saved, complete, ok, err := runner.SavedConfig(s.cfg.OutDir)
	if err != nil {
		return err
	}
	if !ok {
		if s.cfg.Domain == "" && s.cfg.DomainsFile == "" {
			return fmt.Errorf("nothing to resume: no checkpoint at %s. Give the scan's options (--domain or --domains-file), and --outdir if its results are saved elsewhere", path)
		}
		return nil // no unfinished scan: this is a new one
	}
	given := map[string]string{}
	c.Flags().Visit(func(f *pflag.Flag) { given[f.Name] = f.Value.String() })
	// Naming the zones one way replaces the recorded other way.
	if _, ok := given["domain"]; ok {
		saved.DomainsFile = ""
	}
	if _, ok := given["domains-file"]; ok {
		saved.Domain = ""
	}
	*s.cfg = saved
	for name, value := range given {
		if err := c.Flags().Set(name, value); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "%s Using the options recorded in %s; options given now replace them.\n", infoPx, path)
	if !complete {
		if s.cfg.Domain == "" && s.cfg.DomainsFile == "" {
			return fmt.Errorf("the checkpoint at %s was made by an earlier ctz and does not record its zones file: add --domains-file", path)
		}
		fmt.Fprintf(os.Stderr, "%s This checkpoint was made by an earlier ctz: it does not record the nuclei, ZAP, whois, concurrency or rate-delay options. Add them if the scan used them. Results will be saved (--outjson).\n", warnPx)
	}
	return nil
}

func (s *scanCmd) run(c *cobra.Command) error {
	if err := s.restoreOptions(c); err != nil {
		return err
	}
	cfg := *s.cfg
	applyImplied(c, &cfg)
	if err := cfg.Validate(); err != nil {
		return err
	}
	if missing := cfg.MissingDependencies(); len(missing) > 0 {
		var b strings.Builder
		b.WriteString("missing required dependencies:")
		for _, m := range missing {
			b.WriteString("\n    - " + m)
		}
		if hint := install.Hint(missing, install.DetectLocal()); hint != "" {
			b.WriteString("\n\nInstall with:\n" + hint)
		}
		b.WriteString("\n\nInstall the missing dependencies and run ctz again.")
		return errors.New(b.String())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	r := runner.New(cfg, func(e runner.Event) {
		if e.Msg == "" {
			return // a progress event for the TUI (stage, zone, finished): nothing to print
		}
		msg := sanitize.Text(e.Msg) // may quote tool output or remote names
		if e.Level == runner.Warn {
			fmt.Fprintf(os.Stderr, "%s %s\n", warnPx, msg)
			return
		}
		fmt.Fprintf(os.Stderr, "%s %s\n", infoPx, msg)
	})
	out, err := r.Run(ctx)
	if err != nil {
		if path := r.CheckpointPath(); path != "" {
			if _, serr := os.Stat(path); serr == nil {
				fmt.Fprintf(os.Stderr, "%s Finished targets are kept in %s. Run \"ctz scan --resume\" from the same directory to continue (add --outdir if you used it).\n", warnPx, path)
			}
		}
		return err
	}
	// Carry over the sign-offs recorded in the TUI, so the JSON says which
	// findings were already checked on the server.
	if store, err := verify.OpenStore(verify.DefaultPath()); err != nil {
		fmt.Fprintf(os.Stderr, "%s sign-offs not loaded: %v\n", warnPx, err)
	} else {
		store.ApplyAll(out)
	}
	data, err := report.JSON(out)
	if err != nil {
		return err
	}
	if isTerminal(os.Stdout) {
		fmt.Print(report.Colorize(data))
	} else {
		os.Stdout.Write(data)
	}
	if cfg.OutJSON {
		path, err := report.Save(out, cfg.OutDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "%s JSON saved to: %s\n", infoPx, path)
	}
	// The results are written out, so the checkpoint is no longer needed.
	if err := r.FinishCheckpoint(); err != nil {
		fmt.Fprintf(os.Stderr, "%s checkpoint not removed: %v\n", warnPx, err)
	}
	fmt.Fprintf(os.Stderr, "%s Done.\n", infoPx)
	return nil
}

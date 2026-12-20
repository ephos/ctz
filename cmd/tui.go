package cmd

import (
	"errors"

	"github.com/spf13/cobra"

	"ctz/internal/tui"
)

func newTUICmd() *cobra.Command {
	var (
		open, outDir, domain, domainsFile string
		resume                            bool
		concurrency                       int
	)
	c := &cobra.Command{
		Use:   "tui",
		Short: "Interactive terminal UI: configure, run, and browse a scan",
		Example: `  ctz tui
  ctz tui --open ./results/connectivity-results-20261219T170512-0500.json
  ctz tui --resume`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(*cobra.Command, []string) error {
			if resume {
				if open != "" {
					return errors.New("use either --open or --resume, not both")
				}
				return tui.Resume(outDir, domain, domainsFile, concurrency)
			}
			if outDir != "" || domain != "" || domainsFile != "" || concurrency != 0 {
				return errors.New("--outdir, --domain, --domains-file and --concurrency are used with --resume; without it, set them in the form")
			}
			return tui.Run(open)
		},
	}
	f := c.Flags()
	f.StringVar(&open, "open", "", "show a saved results file instead of starting a scan")
	f.BoolVar(&resume, "resume", false, "continue an unfinished scan from its checkpoint, with the options it was started with")
	f.StringVar(&outDir, "outdir", "", "with --resume: the output directory the unfinished scan used")
	f.StringVarP(&domain, "domain", "d", "", "with --resume: the zone, if the checkpoint does not record it")
	f.StringVar(&domainsFile, "domains-file", "", "with --resume: the zones file, if the checkpoint does not record it")
	f.IntVar(&concurrency, "concurrency", 0, "with --resume: number of targets to scan at the same time (default 4)")
	return c
}

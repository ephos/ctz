package cmd

import (
	"github.com/spf13/cobra"

	"ctz/internal/tui"
)

func newTUICmd() *cobra.Command {
	var open string
	c := &cobra.Command{
		Use:   "tui",
		Short: "Interactive terminal UI: configure, run, and browse a scan",
		Example: `  ctz tui
  ctz tui --open ./results/connectivity-results.json`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          func(*cobra.Command, []string) error { return tui.Run(open) },
	}
	c.Flags().StringVar(&open, "open", "", "show a saved results file instead of starting a scan")
	return c
}

// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/carabiner-dev/termtable"
	"github.com/spf13/cobra"
	util "sigs.k8s.io/release-utils/helpers"

	"github.com/carabiner-dev/drop/internal/notifier"
	"github.com/carabiner-dev/drop/pkg/drop"
)

type updateOptions struct {
	Yes   bool
	Quiet bool
	*attestOptions
}

// Validate checks the options. Several apps may be updated, so the
// attestation output can only be a directory.
func (uo *updateOptions) Validate() error {
	errs := []error{}
	if err := uo.attestOptions.Validate(false); err != nil {
		errs = append(errs, err)
	}
	if uo.Out != "" && util.Exists(uo.Out) && !util.IsDir(uo.Out) {
		errs = append(errs, errors.New("--attestation-out must be a directory when updating"))
	}
	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (uo *updateOptions) AddFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().BoolVarP(
		&uo.Yes, "yes", "y", false, "never prompt: update without confirmation and take the default answer to any question",
	)

	cmd.PersistentFlags().BoolVarP(
		&uo.Quiet, "quiet", "q", false, "less verbose output (for scripts, etc)",
	)

	uo.attestOptions.AddFlags(cmd)
}

func addUpdate(parentCmd *cobra.Command) {
	opts := &updateOptions{attestOptions: defaultAttestOptions()}
	attCmd := &cobra.Command{
		Short: "updates the apps installed with drop to their latest releases",
		Long: fmt.Sprintf(`
%s

The %s subcommand checks the apps installed with drop for newer
releases and reinstalls those with updates available, reusing the choices
made when each app was installed: the artifact kind (binary, package or
archive), the binaries directory, the file picked from an archive and the
verification settings.

An app that was installed verified is updated verified, or not at all. One
that was installed with --insecure is verified when policies are published
for the new release by then, and updated without verification when there
still are none.

Before updating, %s prints a summary of the pending updates and
asks for confirmation. Use --yes/-y to skip the confirmation prompt and
any other question, such as which executable to install when the layout
of an app's archive changed (the only one found is taken):

  drop update -y

By default all the installed apps are updated. To update only some of
them, name them as arguments. Apps are named as in "drop rm": by app name
or by the repository they were installed from (org/repo). Names can be
glob patterns, quote them to keep the shell from expanding them:

  drop update cosign
  drop update 'co*' sigstore/gitsign

Pass --attest to write a signed attestation of each app's verification to
the current directory (or the directory set with --attestation-out), see
"drop install --help" for the attestation and signing flags.

`, DropBanner("Update the apps installed with drop"), w2("update"), w2("drop update")),
		Use:               "update [flags] [app...]",
		Example:           fmt.Sprintf("%s update\n%s update cosign 'b*'", appname, appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true

			var lstnr drop.ProgressListener = &notifier.Listener{}
			if opts.Quiet {
				lstnr = &drop.NoopListener{}
			}

			// Attestation options, authenticating the signer up front
			attestOpts, closeSigner, err := opts.DropperOptions(cmd.Context())
			if err != nil {
				return err
			}
			defer closeSigner()

			if opts.Out != "" {
				if err := os.MkdirAll(opts.Out, 0o750); err != nil {
					return fmt.Errorf("creating attestation directory: %w", err)
				}
			}

			dropper, err := drop.New(append([]drop.FuncOption{drop.WithListener(lstnr)}, attestOpts...)...)
			if err != nil {
				return fmt.Errorf("creating dropper: %w", err)
			}

			statuses, err := dropper.CheckUpdates(args...)
			if err != nil {
				return err
			}

			updates := []*drop.UpdateStatus{}
			for _, status := range statuses {
				if status.Error != nil {
					fmt.Printf("  ⚠️  %s: update check failed: %v\n", w(status.Record.Name), status.Error)
					continue
				}
				if status.UpdateAvailable {
					updates = append(updates, status)
				}
			}

			if len(updates) == 0 {
				fmt.Println("  ✨ Everything is up to date!")
				return nil
			}

			// Print the update summary before touching anything
			fmt.Println("\nUpdating:")
			if _, err := updatesTable(updates, interactive()).WriteTo(os.Stdout); err != nil {
				return fmt.Errorf("rendering update summary: %w", err)
			}
			fmt.Printf("\n%d app(s) will be updated.\n", len(updates))

			if !opts.Yes && !confirm() {
				fmt.Println("Operation aborted.")
				return nil
			}

			// Archives whose layout changed since the app was installed
			// may need the user to pick the executable again.
			updateOpts := []drop.FuncGetOption{drop.WithAttestationPath(opts.Out)}
			switch {
			case opts.Yes:
				updateOpts = append(updateOpts, drop.WithArchiveEntrySelector(drop.AcceptSingleArchiveEntry))
			case interactive():
				updateOpts = append(updateOpts, drop.WithArchiveEntrySelector(huhEntrySelector()))
			}

			errs := []error{}
			for _, status := range updates {
				fmt.Printf("\n⬆️  Updating %s to %s:\n", w(status.Record.Name), status.LatestVersion)
				if err := dropper.Update(status, updateOpts...); err != nil {
					if errors.Is(err, drop.ErrInstallAborted) {
						fmt.Printf("  ⏭️  %s left at %s\n", status.Record.Name, status.Record.Version)
						continue
					}
					fmt.Printf("  ❌ updating %s failed: %v\n", status.Record.Name, err)
					errs = append(errs, fmt.Errorf("updating %s: %w", status.Record.Name, err))
				}
			}

			if len(errs) > 0 {
				return fmt.Errorf("%d of %d updates failed: %w", len(errs), len(updates), errors.Join(errs...))
			}
			fmt.Printf("\n  ✨ %d app(s) updated!\n", len(updates))
			return nil
		},
	}
	opts.AddFlags(attCmd)
	parentCmd.AddCommand(attCmd)
}

// updatesTable renders the pending updates as a listing: the app, the
// version jump, how it was installed and where it comes from.
func updatesTable(updates []*drop.UpdateStatus, toTerminal bool) *termtable.Table {
	titles := []string{colName, colVersion, colKind, colRepository}
	rows := make([][]string, 0, len(updates))
	for _, status := range updates {
		kind := status.Record.Kind
		if !status.Record.Verified {
			kind += " (unverified)"
		}
		rows = append(rows, []string{
			status.Record.Name,
			status.Record.Version + " → " + status.LatestVersion,
			kind,
			recordRepository(status.Record),
		})
	}
	return listingTable(titles, rows, toTerminal)
}

// confirm asks the user to approve the pending updates, defaulting to no.
func confirm() bool {
	fmt.Print("Is this ok [y/N]: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

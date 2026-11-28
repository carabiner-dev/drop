// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/carabiner-dev/drop/internal/notifier"
	"github.com/carabiner-dev/drop/pkg/drop"
	"github.com/carabiner-dev/drop/pkg/github"
)

type installOptions struct {
	AppUrl      string
	PolicyRepo  string
	InstallType string
	Entry       string
	Timeout     int
	Quiet       bool
	Yes         bool
	Insecure    bool
	Force       bool
	BinDir      string
	*attestOptions
}

var installTypes = []string{string(drop.ArtifactBinary), string(drop.ArtifactPackage), string(drop.ArtifactArchive)}

// Validates the options in context with arguments
func (io *installOptions) Validate() error {
	errs := []error{}
	if io.AppUrl == "" {
		errs = append(errs, errors.New("app url not set"))
	}

	if io.Timeout == 0 {
		errs = append(errs, errors.New("timeout must be larger than zero"))
	}

	switch io.InstallType {
	case "", "b", "p", "a", string(drop.ArtifactBinary), string(drop.ArtifactPackage), string(drop.ArtifactArchive):
	default:
		errs = append(errs, fmt.Errorf("invalid install type, valid types are %v", installTypes))
	}

	// Naming an archive entry only makes sense when installing from one
	if io.Entry != "" {
		switch io.InstallType {
		case "":
			io.InstallType = string(drop.ArtifactArchive)
		case "a", string(drop.ArtifactArchive):
		default:
			errs = append(errs, errors.New("--entry can only be used when installing from an archive"))
		}
	}

	if io.BinDir == "" {
		errs = append(errs, errors.New("binary directory cannot be empty"))
	}

	if err := io.attestOptions.Validate(io.Insecure); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (io *installOptions) AddFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringVarP(
		&io.AppUrl, "app", "a", "", "app to install",
	)

	cmd.PersistentFlags().StringVar(
		&io.PolicyRepo, "policy-repo", "", "alternative policy source: a GitHub repository or the path of a local git checkout",
	)

	cmd.PersistentFlags().IntVar(
		&io.Timeout, "timeout", 900, "timeout (in seconds) to timeout downloads",
	)

	cmd.PersistentFlags().BoolVarP(
		&io.Quiet, "quiet", "q", false, "less verbose output (for scripts, etc)",
	)

	cmd.PersistentFlags().BoolVar(
		&io.Insecure, "insecure", false, "skip security verification (not recommended)",
	)

	cmd.PersistentFlags().StringVarP(
		&io.InstallType, "type", "t", "", fmt.Sprintf("artifact type to install (%v)", installTypes),
	)

	cmd.PersistentFlags().BoolVar(
		&io.Force, "force", false, "reinstall an app that is already installed",
	)

	cmd.PersistentFlags().StringVar(
		&io.BinDir, "bin-dir", "/usr/local/bin", "directory to install binaries into",
	)

	cmd.PersistentFlags().StringVar(
		&io.Entry, "entry", "", "path of the executable to install from an archive (implies --type=archive)",
	)

	cmd.PersistentFlags().BoolVarP(
		&io.Yes, "yes", "y", false, "never prompt, take the default answer (binary over package, the only executable in an archive)",
	)

	io.attestOptions.AddFlags(cmd)
}

func addInstall(parentCmd *cobra.Command) {
	opts := &installOptions{attestOptions: defaultAttestOptions()}
	attCmd := &cobra.Command{
		Short: "installs a binary or package after verifying it",
		Long: fmt.Sprintf(`
%s

The %s subcommand downloads an app from a GitHub release, verifies it
and installs it in the local system.

After verifying the artifact, %s picks the best way to install the
app: if the release only publishes a binary for the local platform, it gets
installed into the binaries directory (--bin-dir, /usr/local/bin by default).
If the release only ships a package matching the system's package format
(rpm, deb, apk), drop installs it using the package manager.

Binaries shipped inside archives (zip, tar, tar.gz, tar.xz, tar.zst, tar.bz2
or bare gz/xz/zst/bz2 files) are installed too: after verifying the archive,
drop extracts the executable named after the app and installs it like a bare
binary. When the archive has no executable by that name, drop asks which one
to install and remembers the choice for updates. Bare binaries are preferred
over archives; use --type=archive to install from the archive anyway. To
name the file to install without being asked, pass its path inside the
archive with --entry:

  drop install --entry=kubernetes/client/bin/kubectl github.com/org/repo

In scripts and CI, --yes/-y answers every prompt with its default: the
binary when a package is also available, and the only executable found in
an archive. An archive with several executables and no --entry still fails.

When both a binary and a package are available, %s first checks if
the app is already installed as a package (to keep it managed by the package
manager) and otherwise asks which one to install. Use --type to force a
choice without prompting:

  drop install --type=package github.com/org/repo

Installing to system locations usually requires elevated privileges: drop
shells out to sudo, which may ask for your password.

Installing the version of an app that is already installed installs nothing
and succeeds, after checking that the installed file is still the one %s
installed and verifying the artifact again: with the policies as they are
published now, on the evidence kept when it was installed. If the file is
missing or is another, or the artifact no longer passes, the installation
fails. When another version is installed it fails too: run drop update to
upgrade or pass --force to reinstall. A forced install reuses the
choices made the first time unless --type picks another format, in which
case the artifact of the previous installation is removed (the package is
uninstalled or the binary deleted) once the new one is in place:

  drop install --force --type=binary github.com/org/repo

To keep evidence of the verification, pass --attest and %s writes a
signed attestation of the policy evaluation to the current directory (or to
--attestation-out). Choose the type with --attestation-type: the full ampel
result set (default), a SLSA verification summary (vsa) or an in-toto simple
verification result (svr). Attestations are signed with sigstore by default,
using ambient CI credentials when available and asking you to log in
otherwise; the signing flags select a key or another backend and --sign=false
writes the bare statement.

`, DropBanner("Download, verify and install apps from GitHub releases"), w2("install"), w2("drop install"), w2("drop install"), w2("drop"), w2("drop install")),
		Use:               "install",
		Example:           fmt.Sprintf(`%s install github.com/app/repo`, appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		PreRunE: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 && opts.AppUrl == "" {
				opts.AppUrl = args[0]
			}

			if len(args) > 0 && args[0] != opts.AppUrl {
				return fmt.Errorf("spec specified twice (--app and argument)")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			// Validate the options
			if err := opts.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true

			// Parse the asset URL
			asset := github.NewAssetFromURLString(opts.AppUrl)
			if asset == nil {
				return fmt.Errorf("unable to parse app URL: %q", opts.AppUrl)
			}

			if asset.Host == "" {
				asset.Host = "github.com"
			}

			// Set the CLI notifier as the notifier, unless -q was specified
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

			// Create the new dropper instance
			dropper, err := drop.New(append(
				[]drop.FuncOption{
					drop.WithPolicyRepository(opts.PolicyRepo),
					drop.WithListener(lstnr),
				}, attestOpts...,
			)...)
			if err != nil {
				return fmt.Errorf("creating dropper: %w", err)
			}

			installOpts := []drop.FuncGetOption{
				drop.WithTransferTimeOut(opts.Timeout),
				drop.WithVerifyDownloads(!opts.Insecure),
				drop.WithDownloadType(opts.InstallType),
				drop.WithBinDir(opts.BinDir),
				drop.WithAttestationPath(opts.Out),
				drop.WithReinstall(opts.Force),
			}
			if opts.Entry != "" {
				installOpts = append(installOpts, drop.WithRequiredArchiveEntry(opts.Entry))
			}

			// Prompts: with --yes every question gets its default answer
			// (the library defaults to the binary over a package). When
			// running interactively, let the user choose between a binary
			// and a package (unless a type was forced) and pick the
			// executable to install from an archive.
			switch {
			case opts.Yes:
				installOpts = append(installOpts, drop.WithArchiveEntrySelector(drop.AcceptSingleArchiveEntry))
			case interactive():
				if opts.InstallType == "" {
					installOpts = append(installOpts, drop.WithArtifactSelector(huhSelector()))
				}
				installOpts = append(installOpts, drop.WithArchiveEntrySelector(huhEntrySelector()))
			}

			// Run the installation:
			if err := dropper.Install(asset, installOpts...); err != nil {
				switch {
				case errors.Is(err, drop.ErrInstallAborted):
					fmt.Println("Operation aborted.")
					return nil
				case errors.Is(err, drop.ErrOnlyArchives), errors.Is(err, drop.ErrNoInstallableArtifact):
					return fmt.Errorf("%w (try downloading with \"drop get\")", err)
				case errors.Is(err, drop.ErrNoMatchingArchiveEntry):
					return fmt.Errorf("%w (pick one with --entry or run interactively)", err)
				case errors.Is(err, drop.ErrNoPolicyApplies):
					if !opts.Quiet {
						fmt.Println(noPolicyAppliesMessage("install", asset))
					}
					return fmt.Errorf("%w (set %s or use %s)", err, flagPolicyRepo, flagInsecure)
				case errors.Is(err, drop.ErrNoPolicyAvailable):
					if !opts.Quiet {
						fmt.Println(noPolicyMessage("install", asset, opts.PolicyRepo))
					}
					return fmt.Errorf("%w (run \"drop request %s/%s\", set %s or use %s)", err, asset.Org, asset.Repo, flagPolicyRepo, flagInsecure)
				case errors.Is(err, drop.ErrAlreadyInstalled):
					return fmt.Errorf("%w (run \"drop update\" to upgrade or reinstall with --force)", err)
				case errors.Is(err, drop.ErrInstallModified):
					return fmt.Errorf("%w (reinstall with --force)", err)
				}
				return fmt.Errorf("error installing: %w", err)
			}
			return nil
		},
	}
	opts.AddFlags(attCmd)
	parentCmd.AddCommand(attCmd)
}

// interactive returns true when drop runs on a terminal and can prompt.
func interactive() bool {
	return isatty.IsTerminal(os.Stdin.Fd()) && isatty.IsTerminal(os.Stdout.Fd())
}

// huhSelector returns an artifact selector that prompts the user to choose
// between the install candidates using the arrow keys.
func huhSelector() drop.ArtifactSelector {
	return func(candidates []*drop.InstallArtifact) (*drop.InstallArtifact, error) {
		huhOpts := make([]huh.Option[*drop.InstallArtifact], 0, len(candidates))
		for _, candidate := range candidates {
			label := "Binary"
			switch candidate.Kind {
			case drop.ArtifactPackage:
				label = strings.ToUpper(candidate.PackageFormat) + " package"
			case drop.ArtifactArchive:
				label = fmt.Sprintf("Binary (from %s)", candidate.Asset.GetName())
			case drop.ArtifactBinary:
			}
			huhOpts = append(huhOpts, huh.NewOption(label, candidate))
		}

		var chosen *drop.InstallArtifact
		if err := huh.NewSelect[*drop.InstallArtifact]().
			Title("How do you want to install it?").
			Options(huhOpts...).
			Value(&chosen).
			Run(); err != nil {
			return nil, fmt.Errorf("reading user selection: %w", err)
		}
		return chosen, nil
	}
}

// huhEntrySelector returns an archive entry selector that confirms the
// single executable found in an archive or lets the user pick one of several.
func huhEntrySelector() drop.ArchiveEntrySelector {
	return func(archiveName, wanted string, candidates []string) (string, error) {
		if len(candidates) == 1 {
			var install bool
			if err := huh.NewConfirm().
				Title(fmt.Sprintf("%s contains an executable named %q (not %q). Install it?", archiveName, candidates[0], wanted)).
				Value(&install).
				Run(); err != nil {
				return "", fmt.Errorf("reading user confirmation: %w", err)
			}
			if !install {
				return "", drop.ErrInstallAborted
			}
			return candidates[0], nil
		}

		huhOpts := make([]huh.Option[string], 0, len(candidates))
		for _, candidate := range candidates {
			huhOpts = append(huhOpts, huh.NewOption(candidate, candidate))
		}
		var chosen string
		if err := huh.NewSelect[string]().
			Title(fmt.Sprintf("%s has no executable named %q. Which one do you want to install?", archiveName, wanted)).
			Options(huhOpts...).
			Value(&chosen).
			Run(); err != nil {
			return "", fmt.Errorf("reading user selection: %w", err)
		}
		return chosen, nil
	}
}

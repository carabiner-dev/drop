// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	papi "github.com/policylabs/policy/api/v1"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
)

// Policies live in the organization's .github repository, under
// ampel/policies/release/<repo>/ for a repository and under
// ampel/policies/release/_/ for those applying to every release in the org.
const (
	defaultPolicyRepo = ".github"
	policyPathPrefix  = "ampel/policies/release"
	orgPolicyDir      = "_"
)

// CommunityPolicyRepositoryURL is the repository of community maintained
// policies, consulted when a project publishes none of its own.
const CommunityPolicyRepositoryURL = "https://github.com/policylabs/oss"

var (
	ErrNoPolicyAvailable  = errors.New("no verification policies available for artifact")
	ErrVerificationFailed = errors.New("asset failed verification, refusing to install")
	ErrNoPolicyApplies    = errors.New("none of the verification policies apply to this release")
	ErrNoPlatformVariant  = errors.New("no installable variant found for the specified platform")
	ErrInstallAborted     = errors.New("installation aborted")
	ErrAlreadyInstalled   = errors.New("already installed")
	// ErrInstallModified is returned when the version being installed is
	// already recorded as installed, but the file in the system is missing
	// or is no longer the one that was installed.
	ErrInstallModified = errors.New("installed file does not match its installation record")

	// errUpToDate ends an installation early without failing it: the
	// version being installed is already installed.
	errUpToDate = errors.New("already installed and up to date")
)

type Dropper struct {
	Options Options
	client  *github.Client
	impl    installerImplementation
}

func New(funcs ...FuncOption) (*Dropper, error) {
	opts := defaultOptions

	// Create github client
	client, err := github.New()
	if err != nil {
		return nil, fmt.Errorf("creating github client: %w", err)
	}

	d := &Dropper{
		Options: opts,
		client:  client,
		impl:    &defaultImplementation{runner: &execRunner{}},
	}

	for _, fn := range funcs {
		if err := fn(d); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Get downloads and verifies an artifact from a GitHub release.
func (dropper *Dropper) Get(spec github.AssetDataProvider, funcs ...FuncGetOption) error {
	opts := defaultGetOptions
	opts.Options = dropper.Options

	for _, fn := range funcs {
		if err := fn(&opts); err != nil {
			return err
		}
	}

	// Ensure we have the noop listener so we don't have to check everytime
	if opts.Listener == nil {
		opts.Listener = &NoopListener{}
	}

	asset, err := dropper.impl.ChooseAsset(&opts, dropper.client, spec)
	if err != nil {
		return fmt.Errorf("unable to locate a suitable asset: %w", err)
	}

	// Look for the asset polcies
	policies, err := dropper.impl.FetchPolicies(&dropper.Options, asset)
	if err != nil {
		return fmt.Errorf("finding asset polcies: %w", err)
	}

	if len(policies) == 0 && !opts.SkipVerification {
		return ErrNoPolicyAvailable
	}

	downloadPath, err := dropper.impl.DownloadAssetToFile(&opts, asset)
	if err != nil {
		return fmt.Errorf("downloading file: %w", err)
	}

	// Verify the asset data
	if opts.SkipVerification {
		opts.Listener.HandleEvent(
			&Event{Object: EventObjectVerification, Verb: EventVerbSkipped},
		)
	} else {
		ok, resultSet, err := dropper.impl.VerifyAsset(&dropper.Options, policies, asset, downloadPath)
		if err != nil && !errors.Is(err, ErrNoPolicyApplies) {
			_ = os.Remove(downloadPath) //nolint:errcheck
			return fmt.Errorf("error verifying asset: %w", err)
		}

		// The verification is attested whatever its outcome
		if opts.Attest {
			if _, err := dropper.impl.AttestResults(&opts, specName(spec), asset, resultSet); err != nil {
				_ = os.Remove(downloadPath) //nolint:errcheck
				return fmt.Errorf("attesting verification: %w", err)
			}
		}

		// If verification failed, we're done. Policies that all skipped
		// are reported as such rather than as a failed verification.
		if !ok {
			_ = os.Remove(downloadPath) //nolint:errcheck
			if errors.Is(err, ErrNoPolicyApplies) {
				return ErrNoPolicyApplies
			}
			return ErrVerificationFailed
		}
	}

	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectAsset, Verb: EventVerbSaved,
			Data: map[string]string{dataKeyPath: downloadPath},
		},
	)

	return nil
}

// verifyInstalled handles installing a version of an app that is already
// installed, once its installed file was found to be the one that was
// installed: the artifact is verified again, and nothing is installed.
//
// The policies are fetched as for an installation, from where they are
// published: they say who is trusted to have signed the evidence, which is
// not for the local record to tell. The evidence is the one kept with the
// installation, so nothing is downloaded from the release. An artifact that
// no longer passes fails the install: the policies changed their mind about
// it, or what was kept is not what was verified.
//
// An installation that kept no verification results (made without
// verifying, or recorded before they were kept) has nothing to verify
// again, and neither has one being installed without verification.
func (dropper *Dropper) verifyInstalled(opts *GetOptions, record *inventory.Record) error {
	installed := fmt.Sprintf("%s %s is already installed", record.Name, record.Version)
	checked := record.InstalledDigest() != nil
	if checked {
		installed += fmt.Sprintf(", %s is the file that was installed", record.BinPath)
	} else {
		installed += ", the installed files were not checked (its record has no digest of them)"
	}
	done := func(verified bool, note string) error {
		opts.Listener.HandleEvent(&Event{
			Object: EventObjectInstall, Verb: EventVerbSkipped,
			Data: map[string]string{
				"reason":    installed + note,
				dataKeyName: record.Name,
				"version":   record.Version,
				"checked":   strconv.FormatBool(checked),
				"verified":  strconv.FormatBool(verified),
			},
		})
		return nil
	}

	if opts.SkipVerification {
		return done(false, "; not verified again, as verification is disabled")
	}
	// What governs is the record of the installation. An app that was
	// installed without verification is not held to one now: most likely
	// there was nothing to verify it with.
	if !record.Verified {
		return done(false, "; not verified, as it was installed without verification")
	}
	if record.Verification == nil {
		return done(false, "; not verified again, as no verification results were kept with it")
	}

	asset := recordAsset(record)
	policies, err := dropper.impl.FetchPolicies(&dropper.Options, asset)
	if err != nil {
		return fmt.Errorf("finding asset polcies: %w", err)
	}
	if len(policies) == 0 {
		return ErrNoPolicyAvailable
	}

	ok, _, err := dropper.impl.VerifyInstalled(&dropper.Options, policies, record)
	if err != nil && !errors.Is(err, ErrNoPolicyApplies) {
		if errors.Is(err, ErrInstallModified) {
			return err
		}
		return fmt.Errorf("error verifying %s again: %w", record.Name, err)
	}
	if !ok {
		if errors.Is(err, ErrNoPolicyApplies) {
			return ErrNoPolicyApplies
		}
		return fmt.Errorf(
			"%s %s is installed but does not pass verification any more: %w",
			record.Name, record.Version, ErrVerificationFailed,
		)
	}
	return done(true, " and it passed verification again")
}

// Install downloads, verifies and installs an artifact from a release
func (dropper *Dropper) Install(spec github.AssetDataProvider, funcs ...FuncGetOption) error {
	opts := defaultGetOptions
	opts.Options = dropper.Options

	for _, fn := range funcs {
		if err := fn(&opts); err != nil {
			return err
		}
	}

	// Ensure we have the noop listener so we don't have to check everytime
	if opts.Listener == nil {
		opts.Listener = &NoopListener{}
	}

	sysinfo, err := dropper.impl.GetSystemInfo(&dropper.Options)
	if err != nil {
		return fmt.Errorf("reading system information: %w", err)
	}

	artifact, err := dropper.impl.SelectInstallArtifact(&opts, dropper.client, sysinfo, spec)
	if err != nil {
		// Installing what is already installed is not a failure, as long
		// as what is installed still verifies.
		var installed *installedError
		if errors.As(err, &installed) {
			return dropper.verifyInstalled(&opts, installed.record)
		}
		if errors.Is(err, errUpToDate) {
			return nil
		}
		if errors.Is(err, ErrAlreadyInstalled) || errors.Is(err, ErrInstallModified) {
			return err
		}
		return fmt.Errorf("unable to locate a suitable asset: %w", err)
	}

	// Look for the asset polcies
	policies, err := dropper.impl.FetchPolicies(&dropper.Options, artifact.Asset)
	if err != nil {
		return fmt.Errorf("finding asset polcies: %w", err)
	}

	if len(policies) == 0 && !opts.SkipVerification {
		if !opts.VerifyWhenPossible {
			return ErrNoPolicyAvailable
		}
		// Nothing to verify it with, and that is allowed this time
		opts.SkipVerification = true
	}

	// Downlad the asset to install
	downloadPath, err := dropper.impl.DownloadAssetToTmp(&opts, artifact.Asset)
	if err != nil {
		return fmt.Errorf("downloading asset: %w", err)
	}
	// The asset is downloaded to its own temporary directory, remove it
	// (and the verified artifact) once installed or on error.
	defer os.RemoveAll(filepath.Dir(downloadPath)) //nolint:errcheck

	// Verify the asset data. The results of a verification that passed are
	// recorded with the installation.
	var verification *papi.ResultSet
	if opts.SkipVerification {
		opts.Listener.HandleEvent(
			&Event{Object: EventObjectVerification, Verb: EventVerbSkipped},
		)
	} else {
		ok, resultSet, err := dropper.impl.VerifyAsset(&dropper.Options, policies, artifact.Asset, downloadPath)
		if err != nil && !errors.Is(err, ErrNoPolicyApplies) {
			return fmt.Errorf("error verifying asset: %w", err)
		}
		verification = resultSet

		// Policies that do not apply to this release verified nothing.
		// When that is allowed the artifact goes in without verification,
		// and is recorded as such: there are no results to keep.
		unverifiable := !ok && errors.Is(err, ErrNoPolicyApplies) && opts.VerifyWhenPossible
		if unverifiable {
			ok, verification = true, nil
			opts.SkipVerification = true
			opts.Listener.HandleEvent(
				&Event{Object: EventObjectVerification, Verb: EventVerbSkipped},
			)
		}

		// The verification is attested whatever its outcome. The file
		// lands outside the temporary download directory.
		if opts.Attest {
			if _, err := dropper.impl.AttestResults(&opts, installableName(artifact), artifact.Asset, resultSet); err != nil {
				return fmt.Errorf("attesting verification: %w", err)
			}
		}

		// If verification failed, we're done. Policies that all skipped
		// are reported as such rather than as a failed verification.
		if !ok {
			if errors.Is(err, ErrNoPolicyApplies) {
				return ErrNoPolicyApplies
			}
			return ErrVerificationFailed
		}
	}

	// TODO(puerco): Probably here we should output a summary of the verification

	// Keep the results of the verification before touching the system.
	// What drop installs it keeps track of, with what it was verified on:
	// an artifact whose verification cannot be kept is not installed.
	var kept *KeptVerification
	if verification != nil {
		kept, err = dropper.impl.KeepVerification(&opts, artifact, verification)
		if err != nil {
			return fmt.Errorf("keeping the verification results, nothing was installed: %w", err)
		}
	}

	// Install the asset in the system
	if err := dropper.impl.InstallAsset(&opts, sysinfo, artifact, downloadPath); err != nil {
		kept.Discard()
		return fmt.Errorf("installing asset: %w", err)
	}

	// Register the installation in the inventory. The app is installed at
	// this point and that cannot be taken back, but an installation drop
	// has no record of is not one it can vouch for: it is an error.
	if err := dropper.impl.RecordInstall(&opts, artifact, downloadPath, kept); err != nil {
		kept.Discard()
		return fmt.Errorf(
			"%s was installed, but recording the installation failed: %w",
			installableName(artifact), err,
		)
	}

	// When reinstalling in another format (or to another directory), the
	// artifact left by the previous installation is removed so the two
	// don't coexist.
	if staleInstall(opts.previous, artifact, opts.BinDir) {
		if err := dropper.impl.RemoveInstalled(&opts, opts.previous); err != nil {
			return fmt.Errorf(
				"%s installed, but removing the previous %s failed: %w",
				installableName(artifact), opts.previous.Kind, err,
			)
		}
	}

	return nil
}

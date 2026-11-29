// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/policylabs/signer"
	util "sigs.k8s.io/release-utils/helpers"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
	"github.com/carabiner-dev/drop/pkg/system"
)

var defaultOptions = Options{
	CommunityPolicyRepository: CommunityPolicyRepositoryURL,
}

// The default platform is normalized to the canonical OS/arch labels so it
// matches the values parsed from the release asset filenames.
var defaultGetOptions = GetOptions{
	DownloadPath:    ".",
	OS:              system.GetOS(runtime.GOOS),
	Arch:            system.GetArch(runtime.GOARCH),
	TransferTimeOut: 900,
	BinDir:          "/usr/local/bin",
}

type Options struct {
	// PolicyRepository overrides the repository policies are read from.
	PolicyRepository string

	// CommunityPolicyRepository is consulted when a project publishes no
	// policies of its own (and no PolicyRepository override is set). Empty
	// disables the fallback.
	CommunityPolicyRepository string

	Listener ProgressListener

	// Attest enables writing an attestation of every verification
	// performed, in the AttestFormat format.
	Attest bool

	// AttestFormat is the type of attestation written (see
	// AttestationFormats).
	AttestFormat string

	// Signer signs the attestations. When nil, the bare in-toto statement
	// is written instead.
	Signer *signer.Signer
}

type GetOptions struct {
	// Embedded dropper options to pass to implementation
	Options

	// Directory where the asset will be downloaded
	DownloadPath string

	// Platform to download
	OS   string
	Arch string

	// Filename to store the downloaded asset
	FileName string

	// computedFilename is the filename automatically determined when choosing
	// which file to download.
	computedFilename string

	// TransferTimeOut is the number of seconds after which the http request
	// will time out.
	TransferTimeOut int

	// SkipVerification instructs the dropper engine to skip the artifact
	// security verification. This allows the tool to be used as a curl-like
	// thing for repos.
	SkipVerification bool

	// VerifyWhenPossible verifies the artifact when verification policies
	// are published for it and installs it without verification when there
	// are none, or none of them applies to it, instead of refusing to. An
	// artifact that policies apply to and fails them is still refused. It
	// is how an app that was installed without verification is updated:
	// with whatever the release offers by then.
	VerifyWhenPossible bool

	// DownloadType is "a","b" or "p" and determines which download we do
	DownloadType string

	// BinDir is the directory where binaries are installed by the install
	// subcommand.
	BinDir string

	// Selector resolves the choice between a binary and a package when a
	// release offers both for the local system.
	Selector ArtifactSelector

	// ArchiveEntry pins the path inside the archive of the file to install
	// when installing from an archive. Updates set it from the inventory
	// so the choice made when the app was first installed is reused.
	ArchiveEntry string

	// ArchiveEntryRequired makes a missing or non installable ArchiveEntry
	// an error instead of falling back to the regular selection. It is set
	// when the user names the entry explicitly.
	ArchiveEntryRequired bool

	// EntrySelector chooses the executable to install from an archive when
	// none is named after the installable.
	EntrySelector ArchiveEntrySelector

	// AttestationPath is where the attestation of the verification is
	// written: a file path, a directory (which gets the default filename)
	// or empty to use the default filename in the download directory.
	AttestationPath string

	// Reinstall allows installing an app that is already recorded in the
	// inventory. The recorded choices (artifact kind, archive entry) are
	// reused unless overridden, and when the new installation replaces the
	// previous one in another format, the previous artifact is removed.
	Reinstall bool

	// previous is the inventory record of the app being reinstalled, set
	// while selecting the artifact.
	previous *inventory.Record
}

type (
	FuncOption    func(*Dropper) error
	FuncGetOption func(*GetOptions) error
)

// fileScheme prefixes the locators of local git repositories
const fileScheme = "file://"

// localPolicyRepository recognizes a local git checkout given as a policy
// repository: a file:// URL, an absolute path or a path starting with a
// dot. It returns the file:// locator of the checkout. Repository slugs and
// URLs are never taken as local paths.
func localPolicyRepository(spec string) (locator string, local bool, err error) {
	path := spec
	switch {
	case strings.HasPrefix(spec, fileScheme):
		path = strings.TrimPrefix(spec, fileScheme)
	case filepath.IsAbs(spec), strings.HasPrefix(spec, "."):
	default:
		return "", false, nil
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", true, fmt.Errorf("resolving policy repository path: %w", err)
	}
	if !util.IsDir(abs) {
		return "", true, fmt.Errorf("policy repository %q is not a directory", spec)
	}

	// Locators need a slash before a windows drive letter
	slashed := filepath.ToSlash(abs)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return fileScheme + slashed, true, nil
}

// WithPolicyRepository sets the repository policies are read from instead of
// the .github repository of the artifact's organization: a GitHub repository
// (URL or org/repo slug) or a local git checkout given as a file:// URL or
// a directory path (the committed contents are read, not the working tree).
// Policies are read from ampel/policies/release/<repo>/ and the org-wide
// ampel/policies/release/_/ in either case.
func WithPolicyRepository(repoURL string) FuncOption {
	return func(d *Dropper) error {
		if repoURL == "" {
			d.Options.PolicyRepository = ""
			return nil
		}
		if locator, local, err := localPolicyRepository(repoURL); local {
			if err != nil {
				return err
			}
			d.Options.PolicyRepository = locator
			return nil
		}
		str, err := github.RepoURLFromString(repoURL)
		if err != nil {
			return err
		}
		d.Options.PolicyRepository = str
		return nil
	}
}

// WithCommunityPolicyRepository sets the repository of community policies
// consulted when a project has none of its own. An empty URL disables the
// fallback.
func WithCommunityPolicyRepository(repoURL string) FuncOption {
	return func(d *Dropper) error {
		d.Options.CommunityPolicyRepository = repoURL
		return nil
	}
}

func WithListener(listener ProgressListener) FuncOption {
	return func(d *Dropper) error {
		d.Options.Listener = listener
		return nil
	}
}

// WithAttestation enables writing an attestation of every verification in
// the specified format (one of AttestationFormats, the default when empty).
func WithAttestation(format string) FuncOption {
	return func(d *Dropper) error {
		if format == "" {
			format = DefaultAttestationFormat
		}
		if !slices.Contains(AttestationFormats, format) {
			return fmt.Errorf("%w: %q (valid formats: %v)", ErrInvalidAttestationFormat, format, AttestationFormats)
		}
		d.Options.Attest = true
		d.Options.AttestFormat = format
		return nil
	}
}

// WithSigner sets the signer used to sign attestations. A nil signer
// writes unsigned statements.
func WithSigner(s *signer.Signer) FuncOption {
	return func(d *Dropper) error {
		d.Options.Signer = s
		return nil
	}
}

// GetOptions
func WithPlatform(slug string) FuncGetOption {
	return func(o *GetOptions) error {
		os, arch, _ := strings.Cut(slug, "/")
		if os = system.GetOS(os); os == "" {
			return errors.New("invalid OS in platform slug")
		}
		if arch = system.GetArch(arch); arch == "" {
			return errors.New("invalid arch in platform slug")
		}

		o.OS = os
		o.Arch = arch
		return nil
	}
}

func WithDownloadPath(path string) FuncGetOption {
	return func(o *GetOptions) error {
		o.DownloadPath = path
		return nil
	}
}

func WithTransferTimeOut(seconds int) FuncGetOption {
	return func(o *GetOptions) error {
		if seconds == 0 {
			return fmt.Errorf("transfer timeout seconds cannot be zer")
		}
		o.TransferTimeOut = seconds
		return nil
	}
}

func WithVerifyDownloads(verify bool) FuncGetOption {
	return func(o *GetOptions) error {
		o.SkipVerification = !verify
		return nil
	}
}

// WithVerifyWhenPossible verifies the artifact when policies are published
// for it and lets it through without verification when there are none (see
// GetOptions.VerifyWhenPossible).
func WithVerifyWhenPossible(when bool) FuncGetOption {
	return func(o *GetOptions) error {
		o.VerifyWhenPossible = when
		if when {
			o.SkipVerification = false
		}
		return nil
	}
}

func WithBinDir(dir string) FuncGetOption {
	return func(o *GetOptions) error {
		if dir == "" {
			return errors.New("binary directory cannot be empty")
		}
		o.BinDir = dir
		return nil
	}
}

func WithArtifactSelector(fn ArtifactSelector) FuncGetOption {
	return func(o *GetOptions) error {
		o.Selector = fn
		return nil
	}
}

// WithArchiveEntry pins the file to install from an archive, falling back to
// the regular selection when the archive does not hold it anymore.
func WithArchiveEntry(entryPath string) FuncGetOption {
	return func(o *GetOptions) error {
		o.ArchiveEntry = entryPath
		o.ArchiveEntryRequired = false
		return nil
	}
}

// WithRequiredArchiveEntry names the file to install from an archive. The
// installation fails if the archive does not hold an executable at that path.
func WithRequiredArchiveEntry(entryPath string) FuncGetOption {
	return func(o *GetOptions) error {
		if entryPath == "" {
			return errors.New("archive entry cannot be empty")
		}
		o.ArchiveEntry = entryPath
		o.ArchiveEntryRequired = true
		return nil
	}
}

func WithArchiveEntrySelector(fn ArchiveEntrySelector) FuncGetOption {
	return func(o *GetOptions) error {
		o.EntrySelector = fn
		return nil
	}
}

// WithAttestationPath sets where the attestation of the verification is
// written: a file path, a directory or empty for the default location.
func WithAttestationPath(path string) FuncGetOption {
	return func(o *GetOptions) error {
		o.AttestationPath = path
		return nil
	}
}

// WithReinstall allows installing an app that is already installed. The
// choices made when it was first installed are reused unless overridden.
func WithReinstall(reinstall bool) FuncGetOption {
	return func(o *GetOptions) error {
		o.Reinstall = reinstall
		return nil
	}
}

func WithDownloadType(t string) FuncGetOption {
	return func(o *GetOptions) error {
		if t != "" {
			t = t[0:1]
		}
		if t != "" && t != "a" && t != "b" && t != "p" {
			return fmt.Errorf("invalid dowload type")
		}
		o.DownloadType = t
		return nil
	}
}

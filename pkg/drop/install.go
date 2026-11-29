// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/policylabs/ampel/pkg/attest"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/sirupsen/logrus"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
	"github.com/carabiner-dev/drop/pkg/system"
)

var (
	ErrNoInstallableArtifact = errors.New("release has no binary or compatible package for this platform")
	ErrOnlyArchives          = errors.New("release only ships archives in unsupported formats for this platform")
	ErrAmbiguousInstallable  = errors.New("release ships several installables")
)

// ArtifactKind distinguishes the kinds of artifacts the installer can handle.
type ArtifactKind string

const (
	ArtifactBinary  ArtifactKind = "binary"
	ArtifactPackage ArtifactKind = "package"
	ArtifactArchive ArtifactKind = "archive"
)

// Command and filename constants used when installing artifacts
const (
	cmdSudo     = "sudo"
	cmdDnf      = "dnf"
	cmdYum      = "yum"
	cmdRPM      = "rpm"
	cmdApt      = "apt"
	cmdDpkg     = "dpkg"
	cmdApk      = "apk"
	cmdRm       = "rm"
	verbInstall = "install"
	verbRemove  = "remove"
	exeSuffix   = ".exe"

	dataKeyKind = "kind"
	dataKeyName = "name"
	dataKeyPath = "path"
	dataKeySudo = "sudo"

	// dataKeyPrevious flags removal events about the artifact a previous
	// installation left behind (as opposed to an app being uninstalled).
	dataKeyPrevious = "previous"
)

// InstallArtifact is a concrete release asset chosen for installation.
type InstallArtifact struct {
	// Kind is the artifact type: binary, package or archive.
	Kind ArtifactKind

	// PackageFormat is the package type (rpm, deb, apk) when Kind is package.
	PackageFormat string

	// Asset is the release asset variant to download.
	Asset *github.Asset

	// Name is the installable name identifying the app. It keys the app in
	// the inventory and is the name updates look up in newer releases.
	Name string

	// InstallName is the name the binary gets when installed into the path.
	// It usually matches Name (plus .exe on windows) but can differ when
	// the installed file is not named after the installable.
	InstallName string

	// ArchiveEntry is the path inside the archive of the installed file
	// when Kind is archive. It is filled in once the archive is inspected
	// and stays empty for bare compressed files.
	ArchiveEntry string
}

// ArtifactSelector resolves an ambiguous choice between install candidates.
// The CLI injects an interactive implementation when running on a terminal.
type ArtifactSelector func(candidates []*InstallArtifact) (*InstallArtifact, error)

// installCandidates is the classified view of an installable's variants
// for a single platform.
type installCandidates struct {
	// Binary is the bare binary for the platform
	Binary *InstallArtifact

	// Archive is the preferred archive holding a binary for the platform
	Archive *InstallArtifact

	// Package is the system package matching the local package format
	Package *InstallArtifact

	// HasOtherArchive flags archives in formats drop cannot extract
	HasOtherArchive bool

	// HasOtherPkg flags packages in formats the local system does not use
	HasOtherPkg bool
}

// installableArchiveTypes lists the archive types drop can extract binaries
// from, in order of preference when a release ships several for the same
// platform.
var installableArchiveTypes = []string{
	system.ArchiveTgz, system.ArchiveTxz, system.ArchiveTzst, system.ArchiveZip,
	system.ArchiveTbz, system.ArchiveTar, system.ArchiveGz, system.ArchiveXz,
	system.ArchiveZst, system.ArchiveBz2,
}

// archiveRank returns the preference of an archive type (lower is better)
// or -1 when drop cannot install from it.
func archiveRank(archiveType string) int {
	return slices.Index(installableArchiveTypes, archiveType)
}

// preferArchive reports if an archive asset makes a better install candidate
// than the current one: a better ranked format first, then the shortest
// filename, which tends to be the canonical variant.
func preferArchive(current *InstallArtifact, filename, archiveType string) bool {
	if current == nil {
		return true
	}
	currentRank := archiveRank(system.ArchiveExtensions.GetTypeFromFile(current.Asset.GetName()))
	if rank := archiveRank(archiveType); rank != currentRank {
		return rank < currentRank
	}
	return len(filename) < len(current.Asset.GetName())
}

// binaryFileName returns the name a binary gets in the bin dir: the
// installable name, with the .exe extension on windows.
func binaryFileName(name, osName string) string {
	if osName == system.OSWindows && !strings.HasSuffix(name, exeSuffix) {
		return name + exeSuffix
	}
	return name
}

// metadataSuffixes are extensions of files published along release artifacts
// (signatures, SBOMs, certificates, checksums...) that are never installable
// even when their filenames carry platform markers.
var metadataSuffixes = []string{
	".json", ".jsonl", ".sig", ".pem", ".cert", ".crt", ".asc", ".pub",
	".txt", ".md", ".sbom", ".bundle", ".sigstore", ".sha256", ".sha512",
}

// isMetadataFile returns true for release files that hold artifact metadata
// instead of an installable artifact.
func isMetadataFile(name string) bool {
	name = strings.ToLower(name)
	for _, suffix := range metadataSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// classifyInstallCandidates inspects an installable's variants for the given
// platform and classifies them into a binary candidate, an archive candidate
// and a package candidate matching the system's package format.
func classifyInstallCandidates(inst *github.Installable, osName, arch, pkgFormat string) *installCandidates {
	cands := &installCandidates{}
	for _, variant := range inst.Variants {
		if variant.Os != osName || variant.Arch != arch {
			continue
		}

		packageType := system.PackageExtensions.GetTypeFromFile(variant.GetName())
		archiveType := system.ArchiveExtensions.GetTypeFromFile(variant.GetName())

		switch {
		case archiveType != "":
			if archiveRank(archiveType) < 0 {
				cands.HasOtherArchive = true
				continue
			}
			if !preferArchive(cands.Archive, variant.GetName(), archiveType) {
				continue
			}
			cands.Archive = &InstallArtifact{
				Kind: ArtifactArchive, Asset: variant,
				Name: inst.GetName(), InstallName: binaryFileName(inst.GetName(), variant.Os),
			}
		case packageType == "":
			// Signatures, SBOMs and other metadata files also carry
			// platform markers in their names but are not installable.
			if isMetadataFile(variant.GetName()) {
				continue
			}
			// When a release ships more than one binary flavor for the
			// platform, prefer the canonical one: the shortest filename
			// (e.g. cosign-linux-amd64 over cosign-linux-pivkey-amd64).
			if cands.Binary != nil && len(cands.Binary.Asset.GetName()) <= len(variant.GetName()) {
				continue
			}
			cands.Binary = &InstallArtifact{
				Kind: ArtifactBinary, Asset: variant,
				Name: inst.GetName(), InstallName: binaryFileName(inst.GetName(), variant.Os),
			}
		case pkgFormat != "" && packageType == pkgFormat:
			cands.Package = &InstallArtifact{
				Kind: ArtifactPackage, PackageFormat: packageType,
				Asset: variant, Name: inst.GetName(), InstallName: inst.GetName(),
			}
		default:
			cands.HasOtherPkg = true
		}
	}
	return cands
}

// classifySingleAsset builds an install artifact from a single concrete asset,
// for when the user pinned an exact file instead of an installable. The
// artifact is recorded under name, the installable name the asset belongs to.
func classifySingleAsset(asset *github.Asset, name, pkgFormat string) (*InstallArtifact, error) {
	filename := asset.GetName()
	appName := strings.TrimSuffix(name, exeSuffix)
	if archiveType := system.ArchiveExtensions.GetTypeFromFile(filename); archiveType != "" {
		if archiveRank(archiveType) < 0 {
			return nil, ErrOnlyArchives
		}
		return &InstallArtifact{
			Kind: ArtifactArchive, Asset: asset,
			Name: appName, InstallName: binaryFileName(name, asset.Os),
		}, nil
	}
	if pkgType := system.PackageExtensions.GetTypeFromFile(filename); pkgType != "" {
		if pkgFormat == "" || pkgType != pkgFormat {
			return nil, ErrNoInstallableArtifact
		}
		return &InstallArtifact{
			Kind: ArtifactPackage, PackageFormat: pkgType,
			Asset: asset, Name: appName, InstallName: name,
		}, nil
	}
	return &InstallArtifact{
		Kind: ArtifactBinary, Asset: asset, Name: appName, InstallName: binaryFileName(name, asset.Os),
	}, nil
}

// decideArtifact applies the install selection algorithm: honor a forced type,
// use the only candidate available, stay with the package manager when the app
// is already installed as a package, otherwise ask the selector (or default to
// the binary when running non-interactively). An archive is a binary source:
// it stands in for the bare binary when the release ships none, and can be
// forced with the archive type even when a bare binary exists.
func decideArtifact(c *installCandidates, opts *GetOptions, pkgInstalled func(name string) bool) (*InstallArtifact, error) {
	binary := c.Binary
	if binary == nil {
		binary = c.Archive
	}

	switch opts.DownloadType {
	case "a":
		if c.Archive == nil {
			return nil, fmt.Errorf("no installable archive available: %w", ErrNoInstallableArtifact)
		}
		return c.Archive, nil
	case "b":
		if binary == nil {
			return nil, fmt.Errorf("no binary available: %w", ErrNoInstallableArtifact)
		}
		return binary, nil
	case "p":
		if c.Package == nil {
			return nil, fmt.Errorf("no package in the system format available: %w", ErrNoInstallableArtifact)
		}
		return c.Package, nil
	}

	switch {
	case binary == nil && c.Package == nil:
		if c.HasOtherArchive {
			return nil, ErrOnlyArchives
		}
		return nil, ErrNoInstallableArtifact
	case c.Package == nil:
		return binary, nil
	case binary == nil:
		return c.Package, nil
	}

	if pkgInstalled != nil && pkgInstalled(c.Package.InstallName) {
		return c.Package, nil
	}

	if opts.Selector != nil {
		return opts.Selector([]*InstallArtifact{binary, c.Package})
	}

	return binary, nil
}

// buildPackageInstallCmd returns the argv to install a local package file
// using the system's package manager.
func buildPackageInstallCmd(format, pkgPath string, sudo bool, lookPath func(string) (string, error)) ([]string, error) {
	has := func(tool string) bool {
		_, err := lookPath(tool)
		return err == nil
	}

	var argv []string
	switch format {
	case system.PackageRPM:
		switch {
		case has(cmdDnf):
			argv = []string{cmdDnf, verbInstall, "-y", pkgPath}
		case has(cmdYum):
			argv = []string{cmdYum, verbInstall, "-y", pkgPath}
		case has(cmdRPM):
			argv = []string{cmdRPM, "-Uvh", pkgPath}
		default:
			return nil, errors.New("no rpm package manager (dnf/yum/rpm) found in PATH")
		}
	case system.PackageDeb:
		// apt needs a path (not a package name) to install a local file
		abs, err := filepath.Abs(pkgPath)
		if err != nil {
			return nil, fmt.Errorf("resolving package path: %w", err)
		}
		switch {
		case has(cmdApt):
			argv = []string{cmdApt, verbInstall, "-y", abs}
		case has(cmdDpkg):
			argv = []string{cmdDpkg, "-i", abs}
		default:
			return nil, errors.New("no deb package manager (apt/dpkg) found in PATH")
		}
	case system.PackageApk:
		if !has(cmdApk) {
			return nil, errors.New("apk not found in PATH")
		}
		// Local apk files are not signed by a repository key, the artifact
		// was already verified against its policies before reaching this.
		argv = []string{cmdApk, "add", "--allow-untrusted", pkgPath}
	default:
		return nil, fmt.Errorf("unsupported package format %q", format)
	}

	if sudo {
		if !has(cmdSudo) {
			return nil, errors.New("sudo not found in PATH, rerun as root")
		}
		argv = append([]string{cmdSudo}, argv...)
	}
	return argv, nil
}

// buildPackageQueryCmd returns the argv that checks if a package is installed
// in the system. A zero exit code means the package is present.
func buildPackageQueryCmd(format, name string, lookPath func(string) (string, error)) ([]string, error) {
	has := func(tool string) bool {
		_, err := lookPath(tool)
		return err == nil
	}

	switch format {
	case system.PackageRPM:
		if !has(cmdRPM) {
			return nil, errors.New("rpm not found in PATH")
		}
		return []string{cmdRPM, "-q", name}, nil
	case system.PackageDeb:
		if !has(cmdDpkg) {
			return nil, errors.New("dpkg not found in PATH")
		}
		return []string{cmdDpkg, "-s", name}, nil
	case system.PackageApk:
		if !has(cmdApk) {
			return nil, errors.New("apk not found in PATH")
		}
		return []string{cmdApk, "info", "-e", name}, nil
	default:
		return nil, fmt.Errorf("unsupported package format %q", format)
	}
}

// commandRunner abstracts running external commands so the install logic
// can be tested without touching the system.
type commandRunner interface {
	// Run executes a command inheriting the standard streams (so tools
	// like sudo can prompt the user).
	Run(argv []string) error

	// RunSilent executes a command discarding its output.
	RunSilent(argv []string) error

	// LookPath checks if an executable is available in the system path.
	LookPath(file string) (string, error)
}

type execRunner struct{}

func (*execRunner) Run(argv []string) error {
	cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...) //nolint:gosec // argv comes from fixed command tables
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (*execRunner) RunSilent(argv []string) error {
	return exec.CommandContext(context.Background(), argv[0], argv[1:]...).Run() //nolint:gosec // argv comes from fixed command tables
}

func (*execRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

// dirWritable probes a directory for write access by creating a temp file.
func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".drop-write-check-")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()       //nolint:errcheck
	_ = os.Remove(name) //nolint:errcheck
	return true
}

// copyFile copies src to dst setting the supplied mode.
// copyFile installs src at dst with the given mode. The data is written to
// a temporary file next to dst and moved into place, so an executable that
// is running (drop updating itself, for one) is replaced instead of being
// opened for writing, which the kernel refuses with "text file busy".
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) //nolint:gosec
	if err != nil {
		return fmt.Errorf("opening source file: %w", err)
	}
	defer in.Close() //nolint:errcheck

	out, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return fmt.Errorf("creating target file: %w", err)
	}
	tmp := out.Name()
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()    //nolint:errcheck
		_ = os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("copying file data: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("closing target file: %w", err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("setting target mode: %w", err)
	}
	return replaceFile(tmp, dst)
}

// replaceFile moves tmp over dst. Renaming over a running executable works
// on Unix. Windows locks running executables against replacement but lets
// them be renamed, so there the current file is moved aside first and
// removed afterwards (a leftover .old file is left when it is still in use).
func replaceFile(tmp, dst string) error {
	if err := os.Rename(tmp, dst); err == nil {
		return nil
	}
	old := dst + ".old"
	_ = os.Remove(old) //nolint:errcheck
	if err := os.Rename(dst, old); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("moving current file aside: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst) //nolint:errcheck
		_ = os.Remove(tmp)      //nolint:errcheck
		return fmt.Errorf("moving new file into place: %w", err)
	}
	_ = os.Remove(old) //nolint:errcheck
	return nil
}

// installableName returns the name of the app an artifact belongs to. It
// keys the inventory and names attestations. Artifacts built by hand may
// only carry the file name, in which case it is derived from there.
func installableName(artifact *InstallArtifact) string {
	if artifact.Name != "" {
		return artifact.Name
	}
	return strings.TrimSuffix(artifact.InstallName, exeSuffix)
}

// specName returns the name of the artifact a spec points to, defaulting to
// the repository name when the spec does not pin an asset name.
func specName(spec github.AssetDataProvider) string {
	if spec.GetName() != "" {
		return spec.GetName()
	}
	return spec.GetRepo()
}

// SelectInstallArtifact decides which release artifact (binary or system
// package) will be installed on the local system.
func (di *defaultImplementation) SelectInstallArtifact(
	opts *GetOptions, client *github.Client, info *system.Info, spec github.AssetDataProvider,
) (*InstallArtifact, error) {
	assets, err := client.ListReleaseInstallables(spec)
	if err != nil {
		return nil, fmt.Errorf("fetching release assets: %w", err)
	}

	// Compute the package format the system prefers. dmg and msi installs
	// are not supported yet, so macOS and Windows are binary-only for now.
	pkgFormat := system.GetPreferredPackage(info.Family)
	binaryOnly := info.Family == system.OSFamilyMacOS || info.Family == system.OSFamilyWindows
	if binaryOnly {
		pkgFormat = ""
	}

	found, err := findInstallable(assets, spec, opts.OS, opts.Arch)
	if err != nil {
		return nil, err
	}
	if found == nil {
		// Check the variant filenames in case the user pinned an exact file
		// in the URL spec:
		name := specName(spec)
		for _, a := range assets {
			inst, ok := a.(*github.Installable)
			if !ok {
				continue
			}
			for _, v := range inst.Variants {
				if v.GetName() != name {
					continue
				}
				artifact, err := classifySingleAsset(v, inst.GetName(), pkgFormat)
				if err != nil {
					return nil, err
				}
				if err := di.previousInstall(opts, spec, inst.GetName(), v.GetVersion()); err != nil {
					return nil, err
				}
				opts.computedFilename = v.GetName()
				return artifact, nil
			}
		}
		return nil, fmt.Errorf("no asset found for %s", spec.GetRepo())
	}

	inst, ok := found.(*github.Installable)
	if !ok {
		// A plain asset without platform variants, treat it as a single file
		plain, ok := found.(*github.Asset)
		if !ok {
			return nil, ErrNoInstallableArtifact
		}
		artifact, err := classifySingleAsset(plain, plain.GetName(), pkgFormat)
		if err != nil {
			return nil, err
		}
		if err := di.previousInstall(opts, spec, installableName(artifact), plain.GetVersion()); err != nil {
			return nil, err
		}
		opts.computedFilename = plain.GetName()
		return artifact, nil
	}

	// Check the inventory before choosing: an app that is already
	// installed is only reinstalled on request, reusing its choices.
	if err := di.previousInstall(opts, spec, inst.GetName(), inst.GetVersion()); err != nil {
		return nil, err
	}

	cands := classifyInstallCandidates(inst, opts.OS, opts.Arch, pkgFormat)

	if binaryOnly && cands.HasOtherPkg {
		opts.Listener.HandleEvent(&Event{
			Object: EventObjectInstall, Verb: EventVerbSkipped,
			Data: map[string]string{"reason": "package format is not supported yet"},
		})
	}

	artifact, err := decideArtifact(cands, opts, func(name string) bool {
		return di.packageInstalled(pkgFormat, name)
	})
	if err != nil {
		return nil, err
	}

	opts.computedFilename = artifact.Asset.GetName()
	return artifact, nil
}

// packageInstalled checks (best effort) if a package is already installed in
// the system. The queried name is the installable name, which may differ from
// the actual package name; a miss only means the user gets asked.
func (di *defaultImplementation) packageInstalled(format, name string) bool {
	if format == "" || name == "" {
		return false
	}
	argv, err := buildPackageQueryCmd(format, name, di.runner.LookPath)
	if err != nil {
		return false
	}
	return di.runner.RunSilent(argv) == nil
}

// InstallAsset invokes the system mechanism to set up the downloaded artifact
// in the local machine.
func (di *defaultImplementation) InstallAsset(
	opts *GetOptions, info *system.Info, artifact *InstallArtifact, path string,
) error {
	switch artifact.Kind {
	case ArtifactBinary:
		return di.installBinary(opts, info, artifact, path)
	case ArtifactPackage:
		return di.installPackage(opts, artifact, path)
	case ArtifactArchive:
		return di.installArchive(opts, info, artifact, path)
	default:
		return fmt.Errorf("unknown artifact kind %q", artifact.Kind)
	}
}

// installBinary copies the downloaded binary to the configured directory,
// shelling out to sudo when the directory is not writable by the user.
func (di *defaultImplementation) installBinary(
	opts *GetOptions, info *system.Info, artifact *InstallArtifact, path string,
) error {
	target := filepath.Join(opts.BinDir, artifact.InstallName)
	sudo := !dirWritable(opts.BinDir)

	if sudo {
		if info.Os == system.OSWindows {
			return fmt.Errorf("directory %q is not writable", opts.BinDir)
		}
		if _, err := di.runner.LookPath(cmdSudo); err != nil {
			return fmt.Errorf("%q is not writable and sudo is not available, rerun as root or set another binary directory", opts.BinDir)
		}
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectInstall, Verb: EventVerbRunning,
		Data: map[string]string{
			dataKeyKind: string(ArtifactBinary),
			dataKeyName: artifact.InstallName,
			"target":    target,
			dataKeySudo: strconv.FormatBool(sudo),
		},
	})

	if sudo {
		if err := di.runner.Run([]string{cmdSudo, verbInstall, "-m", "0755", path, target}); err != nil {
			return fmt.Errorf("installing binary: %w", err)
		}
	} else {
		if err := copyFile(path, target, 0o755); err != nil {
			return fmt.Errorf("installing binary: %w", err)
		}
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectInstall, Verb: EventVerbDone,
		Data: map[string]string{
			dataKeyKind: string(ArtifactBinary),
			dataKeyName: artifact.InstallName,
			dataKeyPath: target,
		},
	})
	return nil
}

// fileDigest returns the hex-encoded sha256 hash of a file.
func fileDigest(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return "", fmt.Errorf("opening file to hash: %w", err)
	}
	defer f.Close() //nolint:errcheck

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hashing file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RecordInstall registers a successful installation in the user's inventory
// database so it can later be verified, updated or removed. The results of
// the verification the artifact passed, kept before it was installed, become
// part of the record; they are nil when it was installed without verifying
// it.
func (di *defaultImplementation) RecordInstall(
	opts *GetOptions, artifact *InstallArtifact, downloadPath string, kept *KeptVerification,
) error {
	inv, err := di.openInventory()
	if err != nil {
		return err
	}

	// Hash the verified artifact. For binaries this is the same content
	// that landed in the binaries directory, for archives it is the
	// archive the installed file was extracted from.
	digest, err := fileDigest(downloadPath)
	if err != nil {
		return err
	}

	record := &inventory.Record{
		Host:     artifact.Asset.GetHost(),
		Org:      artifact.Asset.GetOrg(),
		Repo:     artifact.Asset.GetRepo(),
		Name:     installableName(artifact),
		Version:  artifact.Asset.GetVersion(),
		Kind:     string(artifact.Kind),
		Asset:    artifact.Asset.GetName(),
		OS:       assetPlatform(artifact.Asset).os,
		Arch:     assetPlatform(artifact.Asset).arch,
		Digest:   map[string]string{algorithmSHA256: digest},
		Verified: kept != nil,
	}

	switch artifact.Kind {
	case ArtifactBinary:
		record.BinPath = filepath.Join(opts.BinDir, artifact.InstallName)
	case ArtifactArchive:
		record.BinPath = filepath.Join(opts.BinDir, artifact.InstallName)
		record.ArchiveEntry = artifact.ArchiveEntry
	case ArtifactPackage:
		record.PackageFormat = artifact.PackageFormat
	}

	// Hash the file as it landed in the system: it is what a later install
	// of the same version checks. For an archive it is not the artifact
	// that was verified but the file extracted from it.
	// A file that cannot be read is recorded without it: a later install
	// then has nothing to check it against, and says so.
	if record.BinPath != "" {
		installed, err := fileDigest(record.BinPath)
		if err != nil {
			logrus.Debugf("not recording the digest of %s: %v", record.BinPath, err)
		} else {
			record.FileDigest = map[string]string{algorithmSHA256: installed}
		}
	}

	// The results of the verification take the place of those of a previous
	// installation, which are about another artifact. Without new ones the
	// old go all the same.
	if kept != nil {
		if err := kept.commit(); err != nil {
			return err
		}
		record.Verification = kept.reference()
	} else if previous := inv.Get(record.Key()); previous != nil {
		removeVerification(inv, previous)
	}

	inv.Add(record)
	if err := inv.Save(); err != nil {
		return fmt.Errorf("saving install inventory: %w", err)
	}
	return nil
}

// platform is the operating system and architecture of a release asset.
type platform struct{ os, arch string }

// assetPlatform returns the platform of an asset, empty when the release
// does not tell.
func assetPlatform(asset github.AssetDataProvider) platform {
	if a, ok := asset.(*github.Asset); ok && a != nil {
		return platform{os: a.Os, arch: a.Arch}
	}
	return platform{}
}

// algorithmSHA256 keys the digests the inventory records.
const algorithmSHA256 = "sha256"

// verificationsDir is the directory, next to the inventory, where the results
// of the verification of each installed artifact are kept.
const verificationsDir = "verifications"

// pendingSuffix marks the results of a verification that are kept but not
// yet part of an installation's record.
const pendingSuffix = ".pending"

// KeptVerification is the results of the verification of an artifact, kept
// before the artifact is installed. Until the installation is recorded they
// sit beside the results of the installation they would replace, which stay
// as they are if the artifact does not get installed.
type KeptVerification struct {
	// path is where the results end up, relative to the inventory, pending
	// where they sit until then and final where they go.
	path, pending, final string
	digest               map[string]string
}

// Discard removes results that will not be part of an installation's record:
// the artifact was not installed. It does nothing to results that already
// are.
func (k *KeptVerification) Discard() {
	if k == nil || k.pending == "" {
		return
	}
	if err := os.Remove(k.pending); err != nil && !errors.Is(err, os.ErrNotExist) {
		logrus.Debugf("removing verification results %s: %v", k.pending, err)
	}
	k.pending = ""
}

// commit puts the results in place, over those of a previous installation.
func (k *KeptVerification) commit() error {
	if k.pending == "" {
		return errors.New("verification results were discarded")
	}
	if err := os.Rename(k.pending, k.final); err != nil {
		return fmt.Errorf("putting verification results in place: %w", err)
	}
	k.pending = ""
	return nil
}

// reference returns what a record says of the results.
func (k *KeptVerification) reference() *inventory.Verification {
	return &inventory.Verification{Path: k.path, Digest: k.digest}
}

// KeepVerification writes the results of the verification an artifact passed
// next to the inventory, as an attestation of the results that carries the
// evidence they were reached on. It is called before the artifact is
// installed: what cannot be kept track of is not installed.
//
// The attestation is not signed. It is a record for drop itself, of what it
// verified and on what: what makes the evidence in it worth anything are
// the signatures of the attestations it carries, which are checked again
// whenever the results are used.
func (di *defaultImplementation) KeepVerification(
	_ *GetOptions, artifact *InstallArtifact, results *papi.ResultSet,
) (*KeptVerification, error) {
	if results == nil {
		return nil, errors.New("no verification results to keep")
	}
	inv, err := di.openInventory()
	if err != nil {
		return nil, err
	}
	dir := inv.Dir()
	if dir == "" {
		return nil, errors.New("inventory is not bound to a file")
	}
	rel := filepath.Join(
		verificationsDir, pathSegment(artifact.Asset.GetHost()), pathSegment(artifact.Asset.GetOrg()),
		pathSegment(artifact.Asset.GetRepo()), pathSegment(installableName(artifact))+".intoto.json",
	)
	kept := &KeptVerification{
		path:  filepath.ToSlash(rel),
		final: filepath.Join(dir, rel),
	}
	kept.pending = kept.final + pendingSuffix

	if err := os.MkdirAll(filepath.Dir(kept.final), 0o750); err != nil {
		return nil, fmt.Errorf("creating verifications directory: %w", err)
	}
	if err := attest.New().AttestToFile(kept.pending, results, attest.WithFormat(DefaultAttestationFormat)); err != nil {
		_ = os.Remove(kept.pending) //nolint:errcheck
		return nil, fmt.Errorf("writing verification results: %w", err)
	}
	digest, err := fileDigest(kept.pending)
	if err != nil {
		_ = os.Remove(kept.pending) //nolint:errcheck
		return nil, err
	}
	kept.digest = map[string]string{algorithmSHA256: digest}
	return kept, nil
}

// removeVerification deletes the verification results kept for a record, if
// any. Failing to is not an error worth stopping for: the file is left
// behind and overwritten by the next installation of the app.
func removeVerification(inv *inventory.Inventory, record *inventory.Record) {
	if record.Verification == nil || record.Verification.Path == "" || inv.Dir() == "" {
		return
	}
	path := verificationPath(inv, record)
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		logrus.Debugf("removing verification results %s: %v", path, err)
	}
}

// verificationPath returns the path of the verification results a record
// points to, empty when it points to none or outside of where they are kept.
func verificationPath(inv *inventory.Inventory, record *inventory.Record) string {
	if record.Verification == nil || record.Verification.Path == "" || inv.Dir() == "" {
		return ""
	}
	rel := filepath.FromSlash(record.Verification.Path)
	if !filepath.IsLocal(rel) || !strings.HasPrefix(filepath.ToSlash(filepath.Clean(rel)), verificationsDir+"/") {
		return ""
	}
	return filepath.Join(inv.Dir(), rel)
}

// pathSegment makes a name safe to use as one element of a file path.
func pathSegment(name string) string {
	name = strings.NewReplacer("/", "_", `\`, "_", ":", "_").Replace(name)
	if name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}

// openInventory loads the install inventory from its configured location.
func (di *defaultImplementation) openInventory() (*inventory.Inventory, error) {
	var inv *inventory.Inventory
	var err error
	if di.inventoryPath == "" {
		inv, err = inventory.Open()
	} else {
		inv, err = inventory.OpenFile(di.inventoryPath)
	}
	if err != nil {
		return nil, fmt.Errorf("opening install inventory: %w", err)
	}
	return inv, nil
}

// installedError is how selecting what to install ends when the version
// being installed is already installed and the installed file is the one
// that was installed. It carries the record of that installation, for the
// caller to verify it again (see Dropper.verifyInstalled). It is errUpToDate.
type installedError struct {
	record *inventory.Record
}

func (e *installedError) Error() string { return errUpToDate.Error() }
func (e *installedError) Unwrap() error { return errUpToDate }

// previousInstall looks up the inventory record of the app about to be
// installed, at the version the release resolved to, and applies it to the
// options (see applyPreviousInstall). When that version is already installed
// it answers an installedError with the record.
func (di *defaultImplementation) previousInstall(opts *GetOptions, spec github.RepoDataProvider, name, version string) error {
	inv, err := di.openInventory()
	if err != nil {
		return err
	}
	key := (&inventory.Record{
		Host: spec.GetHost(), Org: spec.GetOrg(), Repo: spec.GetRepo(), Name: name,
	}).Key()
	record := inv.Get(key)
	err = applyPreviousInstall(opts, record, version)
	if errors.Is(err, errUpToDate) {
		return &installedError{record: record}
	}
	return err
}

// applyPreviousInstall handles the inventory record of an app that is being
// installed again, at the given version.
//
// Unless reinstalling was requested, what happens depends on what is
// recorded as installed:
//
//   - Another version: ErrAlreadyInstalled. Upgrading is not what install
//     does.
//   - The same version, and the installed file is the one that was
//     installed: errUpToDate, there is nothing to do.
//   - The same version, and the file is missing or is another:
//     ErrInstallModified. Something changed it, which is for the user to
//     look at and not for an install to paper over.
//   - The same version, and the record has nothing to check the file
//     against (a package, or an archive recorded before the digest of the
//     extracted file was kept): errUpToDate as well.
//
// When reinstalling was requested, the record is kept to clean up after the
// new installation and its choices (artifact kind and archive entry) become
// the defaults, so the app is reinstalled the way it was unless the caller
// picked another type.
func applyPreviousInstall(opts *GetOptions, record *inventory.Record, version string) error {
	if record == nil {
		return nil
	}
	if !opts.Reinstall {
		if version == "" || record.Version != version {
			return fmt.Errorf("%s %s is %w", record.Name, record.Version, ErrAlreadyInstalled)
		}
		if err := checkInstalled(record); err != nil {
			return err
		}
		return errUpToDate
	}
	opts.previous = record
	if opts.DownloadType != "" {
		return nil
	}
	switch record.Kind {
	case string(ArtifactBinary):
		opts.DownloadType = "b"
	case string(ArtifactPackage):
		opts.DownloadType = "p"
	case string(ArtifactArchive):
		opts.DownloadType = "a"
		if opts.ArchiveEntry == "" {
			opts.ArchiveEntry = record.ArchiveEntry
		}
	}
	return nil
}

// checkInstalled checks the file a record says is installed against the
// digest the record keeps of it. A record with nothing to check against
// passes.
func checkInstalled(record *inventory.Record) error {
	expected := record.InstalledDigest()[algorithmSHA256]
	if expected == "" {
		return nil
	}
	actual, err := fileDigest(record.BinPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf(
				"%s %s is recorded as installed but %s is missing: %w",
				record.Name, record.Version, record.BinPath, ErrInstallModified,
			)
		}
		return fmt.Errorf("checking installed %s: %w", record.Name, err)
	}
	if actual != expected {
		return fmt.Errorf(
			"%s %s is installed but %s is not the file that was installed: %w",
			record.Name, record.Version, record.BinPath, ErrInstallModified,
		)
	}
	return nil
}

// staleInstall reports if the artifact left by a previous installation is
// not replaced by the new one and must be removed: a package superseded by a
// binary, a binary superseded by a package, or a binary installed to another
// path. Packages replacing packages are upgraded by the package manager and
// binaries reinstalled to the same path are overwritten.
func staleInstall(previous *inventory.Record, artifact *InstallArtifact, binDir string) bool {
	if previous == nil {
		return false
	}
	switch previous.Kind {
	case string(ArtifactPackage):
		return artifact.Kind != ArtifactPackage
	case string(ArtifactBinary), string(ArtifactArchive):
		if previous.BinPath == "" {
			return false
		}
		if artifact.Kind == ArtifactPackage {
			return true
		}
		return previous.BinPath != filepath.Join(binDir, artifact.InstallName)
	}
	return false
}

// RemoveInstalled removes the artifact an installation left in the system:
// a binary file (through sudo when its directory is not writable) or a
// package, through the package manager. It serves both to uninstall an app
// and to clean up after a reinstall in another format or directory.
func (di *defaultImplementation) RemoveInstalled(opts *GetOptions, record *inventory.Record) error {
	switch record.Kind {
	case string(ArtifactPackage):
		return di.removePackage(opts, record)
	case string(ArtifactBinary), string(ArtifactArchive):
		return di.removeBinary(opts, record)
	default:
		return fmt.Errorf("unknown artifact kind %q", record.Kind)
	}
}

// removePackage uninstalls a package recorded in the inventory.
func (di *defaultImplementation) removePackage(opts *GetOptions, record *inventory.Record) error {
	sudo := os.Geteuid() != 0
	argv, err := buildPackageRemoveCmd(record.PackageFormat, record.Name, sudo, di.runner.LookPath)
	if err != nil {
		return err
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectRemove, Verb: EventVerbRunning,
		Data: map[string]string{
			dataKeyKind:     string(ArtifactPackage),
			"format":        record.PackageFormat,
			dataKeyName:     record.Name,
			dataKeySudo:     strconv.FormatBool(sudo),
			dataKeyPrevious: strconv.FormatBool(removingPrevious(opts, record)),
		},
	})

	if err := di.runner.Run(argv); err != nil {
		return fmt.Errorf("removing %s package: %w", record.PackageFormat, err)
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectRemove, Verb: EventVerbDone,
		Data: map[string]string{dataKeyKind: string(ArtifactPackage), dataKeyName: record.Name},
	})
	return nil
}

// removeBinary deletes the binary a previous installation placed in the
// binaries directory. A file that is already gone is not an error.
func (di *defaultImplementation) removeBinary(opts *GetOptions, record *inventory.Record) error {
	if record.BinPath == "" {
		return nil
	}
	if _, err := os.Lstat(record.BinPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("checking previous binary: %w", err)
	}

	dir := filepath.Dir(record.BinPath)
	sudo := !dirWritable(dir)
	if sudo {
		if runtime.GOOS == "windows" {
			return fmt.Errorf("directory %q is not writable", dir)
		}
		if _, err := di.runner.LookPath(cmdSudo); err != nil {
			return fmt.Errorf("%q is not writable and sudo is not available, rerun as root", dir)
		}
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectRemove, Verb: EventVerbRunning,
		Data: map[string]string{
			dataKeyKind:     record.Kind,
			dataKeyName:     record.Name,
			dataKeyPath:     record.BinPath,
			dataKeySudo:     strconv.FormatBool(sudo),
			dataKeyPrevious: strconv.FormatBool(removingPrevious(opts, record)),
		},
	})

	if sudo {
		if err := di.runner.Run([]string{cmdSudo, cmdRm, "-f", record.BinPath}); err != nil {
			return fmt.Errorf("removing previous binary: %w", err)
		}
	} else if err := os.Remove(record.BinPath); err != nil {
		return fmt.Errorf("removing previous binary: %w", err)
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectRemove, Verb: EventVerbDone,
		Data: map[string]string{dataKeyKind: record.Kind, dataKeyName: record.Name, dataKeyPath: record.BinPath},
	})
	return nil
}

// removingPrevious reports whether record is the artifact left by the
// installation a reinstall is replacing, rather than an app being removed.
func removingPrevious(opts *GetOptions, record *inventory.Record) bool {
	return opts.previous != nil && opts.previous.Key() == record.Key()
}

// buildPackageRemoveCmd returns the argv to uninstall a package by name
// using the system's package manager.
func buildPackageRemoveCmd(format, name string, sudo bool, lookPath func(string) (string, error)) ([]string, error) {
	has := func(tool string) bool {
		_, err := lookPath(tool)
		return err == nil
	}

	var argv []string
	switch format {
	case system.PackageRPM:
		switch {
		case has(cmdDnf):
			argv = []string{cmdDnf, verbRemove, "-y", name}
		case has(cmdYum):
			argv = []string{cmdYum, verbRemove, "-y", name}
		case has(cmdRPM):
			argv = []string{cmdRPM, "-e", name}
		default:
			return nil, errors.New("no rpm package manager (dnf/yum/rpm) found in PATH")
		}
	case system.PackageDeb:
		switch {
		case has(cmdApt):
			argv = []string{cmdApt, verbRemove, "-y", name}
		case has(cmdDpkg):
			argv = []string{cmdDpkg, "-r", name}
		default:
			return nil, errors.New("no deb package manager (apt/dpkg) found in PATH")
		}
	case system.PackageApk:
		if !has(cmdApk) {
			return nil, errors.New("apk not found in PATH")
		}
		argv = []string{cmdApk, "del", name}
	default:
		return nil, fmt.Errorf("unsupported package format %q", format)
	}

	if sudo {
		if !has(cmdSudo) {
			return nil, errors.New("sudo not found in PATH, rerun as root")
		}
		argv = append([]string{cmdSudo}, argv...)
	}
	return argv, nil
}

// installPackage installs the downloaded package using the system's package
// manager, through sudo when not running as root.
func (di *defaultImplementation) installPackage(
	opts *GetOptions, artifact *InstallArtifact, path string,
) error {
	sudo := os.Geteuid() != 0
	argv, err := buildPackageInstallCmd(artifact.PackageFormat, path, sudo, di.runner.LookPath)
	if err != nil {
		return err
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectInstall, Verb: EventVerbRunning,
		Data: map[string]string{
			dataKeyKind: string(ArtifactPackage),
			"format":    artifact.PackageFormat,
			dataKeyName: artifact.InstallName,
			dataKeySudo: strconv.FormatBool(sudo),
		},
	})

	if err := di.runner.Run(argv); err != nil {
		return fmt.Errorf("installing %s package: %w", artifact.PackageFormat, err)
	}

	opts.Listener.HandleEvent(&Event{
		Object: EventObjectInstall, Verb: EventVerbDone,
		Data: map[string]string{
			dataKeyKind: string(ArtifactPackage),
			dataKeyName: artifact.InstallName,
		},
	})
	return nil
}

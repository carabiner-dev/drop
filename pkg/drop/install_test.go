// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
	"github.com/carabiner-dev/drop/pkg/system"
)

type fakeRunner struct {
	paths     map[string]bool
	run       [][]string
	silent    [][]string
	runErr    error
	silentErr error
}

func (f *fakeRunner) Run(argv []string) error {
	f.run = append(f.run, argv)
	return f.runErr
}

func (f *fakeRunner) RunSilent(argv []string) error {
	f.silent = append(f.silent, argv)
	return f.silentErr
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.paths[file] {
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("executable file not found in $PATH")
}

const (
	testOptBin  = "/opt/bin"
	testOrg     = "carabiner-dev"
	testAppName = "drop"
	testBinFile = "drop-linux-amd64"
	testTgzFile = "drop-linux-amd64.tar.gz"
	testExeFile = "drop-windows-amd64.exe"
	testToolExe = "tool.exe"
	testRPMFile = "drop-1.0.0-1.x86_64.rpm"
	testRPMPath = "/tmp/d/drop.rpm"
	testDebPath = "/tmp/d/drop.deb"
)

func testInstallable() *github.Installable {
	return &github.Installable{
		Name: testAppName,
		Variants: []*github.Asset{
			{Name: testBinFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "drop-linux-arm64", Os: system.OSLinux, Arch: system.ArchArm64},
			{Name: "drop_1.0.0_amd64.deb", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: testRPMFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: testTgzFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "drop-linux-amd64.zip", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "drop_1.0.0_linux_amd64.flatpak", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "drop-linux-arm64.AppImage", Os: system.OSLinux, Arch: system.ArchArm64},
			{Name: "drop-linux-arm64.rar", Os: system.OSLinux, Arch: system.ArchArm64},
			{Name: "drop-darwin-arm64.dmg", Os: system.OSDarwin, Arch: system.ArchArm64},
			{Name: "drop-darwin-arm64.tar.zst", Os: system.OSDarwin, Arch: system.ArchArm64},
			{Name: testExeFile, Os: system.OSWindows, Arch: system.ArchAMD64},
		},
	}
}

func TestClassifyInstallCandidates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		os              string
		arch            string
		pkgFormat       string
		binaryName      string // expected variant filename, "" = no binary
		installName     string
		pkgName         string // expected variant filename, "" = no package
		archiveName     string // expected variant filename, "" = no archive
		hasOtherArchive bool
		hasOtherPkg     bool
	}{
		{
			name: "linux-rpm", os: system.OSLinux, arch: system.ArchAMD64, pkgFormat: system.PackageRPM,
			binaryName: testBinFile, installName: testAppName,
			pkgName: testRPMFile, archiveName: testTgzFile, hasOtherPkg: true,
		},
		{
			name: "linux-deb", os: system.OSLinux, arch: system.ArchAMD64, pkgFormat: system.PackageDeb,
			binaryName: testBinFile, installName: testAppName,
			pkgName: "drop_1.0.0_amd64.deb", archiveName: testTgzFile, hasOtherPkg: true,
		},
		{
			name: "linux-arm64-binary-and-rar", os: system.OSLinux, arch: system.ArchArm64, pkgFormat: system.PackageRPM,
			binaryName: "drop-linux-arm64", installName: testAppName, hasOtherArchive: true, hasOtherPkg: true,
		},
		{
			name: "windows-exe", os: system.OSWindows, arch: system.ArchAMD64, pkgFormat: "",
			binaryName: testExeFile, installName: "drop.exe",
		},
		{
			name: "darwin-archive-and-dmg", os: system.OSDarwin, arch: system.ArchArm64, pkgFormat: "",
			archiveName: "drop-darwin-arm64.tar.zst", hasOtherPkg: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cands := classifyInstallCandidates(testInstallable(), tc.os, tc.arch, tc.pkgFormat)

			if tc.binaryName == "" {
				require.Nil(t, cands.Binary)
			} else {
				require.NotNil(t, cands.Binary)
				require.Equal(t, tc.binaryName, cands.Binary.Asset.GetName())
				require.Equal(t, testAppName, cands.Binary.Name)
				require.Equal(t, tc.installName, cands.Binary.InstallName)
				require.Equal(t, ArtifactBinary, cands.Binary.Kind)
			}

			if tc.pkgName == "" {
				require.Nil(t, cands.Package)
			} else {
				require.NotNil(t, cands.Package)
				require.Equal(t, tc.pkgName, cands.Package.Asset.GetName())
				require.Equal(t, testAppName, cands.Package.Name)
				require.Equal(t, testAppName, cands.Package.InstallName)
				require.Equal(t, tc.pkgFormat, cands.Package.PackageFormat)
				require.Equal(t, ArtifactPackage, cands.Package.Kind)
			}

			if tc.archiveName == "" {
				require.Nil(t, cands.Archive)
			} else {
				require.NotNil(t, cands.Archive)
				require.Equal(t, tc.archiveName, cands.Archive.Asset.GetName())
				require.Equal(t, testAppName, cands.Archive.Name)
				require.Equal(t, binaryFileName(testAppName, tc.os), cands.Archive.InstallName)
				require.Equal(t, ArtifactArchive, cands.Archive.Kind)
			}

			require.Equal(t, tc.hasOtherArchive, cands.HasOtherArchive)
			require.Equal(t, tc.hasOtherPkg, cands.HasOtherPkg)
		})
	}
}

func TestClassifyArchivePreference(t *testing.T) {
	t.Parallel()
	variants := func(names ...string) *github.Installable {
		inst := &github.Installable{Name: testAppName}
		for _, name := range names {
			inst.Variants = append(inst.Variants, &github.Asset{Name: name, Os: system.OSLinux, Arch: system.ArchAMD64})
		}
		return inst
	}
	for _, tc := range []struct {
		name            string
		inst            *github.Installable
		expect          string
		hasOtherArchive bool
	}{
		{"tgz-over-zip", variants("drop-linux-amd64.zip", testTgzFile), testTgzFile, false},
		{"txz-over-zip", variants("drop-linux-amd64.zip", "drop-linux-amd64.tar.xz"), "drop-linux-amd64.tar.xz", false},
		{"zip-over-tbz", variants("drop-linux-amd64.tar.bz2", "drop-linux-amd64.zip"), "drop-linux-amd64.zip", false},
		{"tar-over-bare-gz", variants("drop-linux-amd64.gz", "drop-linux-amd64.tar"), "drop-linux-amd64.tar", false},
		{"shortest-name-on-ties", variants("drop-linux-amd64-full.tar.gz", testTgzFile, "drop-linux-amd64-slim.tar.gz"), testTgzFile, false},
		{"unsupported-ignored", variants("drop-linux-amd64.7z", "drop-linux-amd64.rar", testTgzFile), testTgzFile, true},
		{"unsupported-only", variants("drop-linux-amd64.7z"), "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cands := classifyInstallCandidates(tc.inst, system.OSLinux, system.ArchAMD64, system.PackageRPM)
			if tc.expect == "" {
				require.Nil(t, cands.Archive)
			} else {
				require.NotNil(t, cands.Archive)
				require.Equal(t, tc.expect, cands.Archive.Asset.GetName())
			}
			require.Equal(t, tc.hasOtherArchive, cands.HasOtherArchive)
			require.Nil(t, cands.Binary)
		})
	}
}

func TestClassifySingleAsset(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		asset       *github.Asset
		installName string
		pkgFormat   string
		expectKind  ArtifactKind
		expectName  string
		expectFile  string
		expectErr   error
	}{
		{
			name:        "linux-binary",
			asset:       &github.Asset{Name: testBinFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			installName: testAppName, pkgFormat: system.PackageRPM,
			expectKind: ArtifactBinary, expectName: testAppName, expectFile: testAppName,
		},
		{
			name:        "windows-binary-adds-exe",
			asset:       &github.Asset{Name: testExeFile, Os: system.OSWindows, Arch: system.ArchAMD64},
			installName: testAppName,
			expectKind:  ArtifactBinary, expectName: testAppName, expectFile: testAppName + exeSuffix,
		},
		{
			name:        "windows-plain-asset-keeps-exe",
			asset:       &github.Asset{Name: testToolExe, Os: system.OSWindows},
			installName: testToolExe,
			expectKind:  ArtifactBinary, expectName: "tool", expectFile: testToolExe,
		},
		{
			name:        "matching-package",
			asset:       &github.Asset{Name: testRPMFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			installName: testAppName, pkgFormat: system.PackageRPM,
			expectKind: ArtifactPackage, expectName: testAppName, expectFile: testAppName,
		},
		{
			name:        "other-package-format",
			asset:       &github.Asset{Name: testRPMFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			installName: testAppName, pkgFormat: system.PackageDeb,
			expectErr: ErrNoInstallableArtifact,
		},
		{
			name:        "tgz-archive",
			asset:       &github.Asset{Name: testTgzFile, Os: system.OSLinux, Arch: system.ArchAMD64},
			installName: testAppName, pkgFormat: system.PackageRPM,
			expectKind: ArtifactArchive, expectName: testAppName, expectFile: testAppName,
		},
		{
			name:        "windows-archive",
			asset:       &github.Asset{Name: "drop-windows-amd64.zip", Os: system.OSWindows, Arch: system.ArchAMD64},
			installName: testAppName,
			expectKind:  ArtifactArchive, expectName: testAppName, expectFile: testAppName + exeSuffix,
		},
		{
			name:        "unsupported-archive",
			asset:       &github.Asset{Name: "drop-linux-amd64.rar", Os: system.OSLinux, Arch: system.ArchAMD64},
			installName: testAppName, pkgFormat: system.PackageRPM,
			expectErr: ErrOnlyArchives,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			artifact, err := classifySingleAsset(tc.asset, tc.installName, tc.pkgFormat)
			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				require.Nil(t, artifact)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expectKind, artifact.Kind)
			require.Equal(t, tc.expectName, artifact.Name)
			require.Equal(t, tc.expectFile, artifact.InstallName)
			require.Same(t, tc.asset, artifact.Asset)
		})
	}
}

func TestDecideArtifact(t *testing.T) {
	t.Parallel()
	binary := &InstallArtifact{Kind: ArtifactBinary, InstallName: testAppName}
	archive := &InstallArtifact{Kind: ArtifactArchive, InstallName: testAppName}
	pkg := &InstallArtifact{Kind: ArtifactPackage, PackageFormat: system.PackageRPM, InstallName: testAppName}

	pickPackage := func(cands []*InstallArtifact) (*InstallArtifact, error) {
		require.Len(t, cands, 2)
		return cands[1], nil
	}
	pickFirst := func(cands []*InstallArtifact) (*InstallArtifact, error) {
		require.Len(t, cands, 2)
		require.Equal(t, ArtifactPackage, cands[1].Kind, "the package is always offered second")
		return cands[0], nil
	}

	for _, tc := range []struct {
		name         string
		cands        *installCandidates
		downloadType string
		selector     ArtifactSelector
		installed    bool
		expect       *InstallArtifact
		expectErr    error
	}{
		{name: "forced-binary", cands: &installCandidates{Binary: binary, Package: pkg}, downloadType: "b", expect: binary},
		{name: "forced-package", cands: &installCandidates{Binary: binary, Package: pkg}, downloadType: "p", expect: pkg},
		{name: "forced-binary-missing", cands: &installCandidates{Package: pkg}, downloadType: "b", expectErr: ErrNoInstallableArtifact},
		{name: "forced-package-missing", cands: &installCandidates{Binary: binary}, downloadType: "p", expectErr: ErrNoInstallableArtifact},
		{name: "only-binary", cands: &installCandidates{Binary: binary}, expect: binary},
		{name: "only-package", cands: &installCandidates{Package: pkg}, expect: pkg},
		{name: "none", cands: &installCandidates{}, expectErr: ErrNoInstallableArtifact},
		{name: "only-unsupported-archives", cands: &installCandidates{HasOtherArchive: true}, expectErr: ErrOnlyArchives},
		{name: "both-already-installed", cands: &installCandidates{Binary: binary, Package: pkg}, installed: true, expect: pkg},
		{name: "both-selector", cands: &installCandidates{Binary: binary, Package: pkg}, selector: pickPackage, expect: pkg},
		{name: "both-no-selector-defaults-binary", cands: &installCandidates{Binary: binary, Package: pkg}, expect: binary},

		// Archives are a binary source
		{name: "forced-archive", cands: &installCandidates{Binary: binary, Archive: archive, Package: pkg}, downloadType: "a", expect: archive},
		{name: "forced-archive-missing", cands: &installCandidates{Binary: binary, Package: pkg}, downloadType: "a", expectErr: ErrNoInstallableArtifact},
		{name: "forced-archive-unsupported", cands: &installCandidates{Binary: binary, HasOtherArchive: true}, downloadType: "a", expectErr: ErrNoInstallableArtifact},
		{name: "forced-binary-prefers-binary", cands: &installCandidates{Binary: binary, Archive: archive}, downloadType: "b", expect: binary},
		{name: "forced-binary-falls-back-to-archive", cands: &installCandidates{Archive: archive, Package: pkg}, downloadType: "b", expect: archive},
		{name: "only-archive", cands: &installCandidates{Archive: archive}, expect: archive},
		{name: "binary-and-archive", cands: &installCandidates{Binary: binary, Archive: archive}, expect: binary},
		{name: "archive-and-package-selector", cands: &installCandidates{Archive: archive, Package: pkg}, selector: pickFirst, expect: archive},
		{name: "archive-and-package-already-installed", cands: &installCandidates{Archive: archive, Package: pkg}, installed: true, expect: pkg},
		{name: "archive-and-package-no-selector", cands: &installCandidates{Archive: archive, Package: pkg}, expect: archive},
		{name: "package-and-unsupported-archive", cands: &installCandidates{Package: pkg, HasOtherArchive: true}, expect: pkg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &GetOptions{DownloadType: tc.downloadType, Selector: tc.selector}
			res, err := decideArtifact(tc.cands, opts, func(string) bool { return tc.installed })
			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				return
			}
			require.NoError(t, err)
			require.Same(t, tc.expect, res)
		})
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	require.NoError(t, err)
	return abs
}

func TestBuildPackageInstallCmd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		format    string
		path      string
		sudo      bool
		paths     map[string]bool
		expect    []string
		expectErr bool
	}{
		{
			name: "rpm-dnf-sudo", format: system.PackageRPM, path: testRPMPath, sudo: true,
			paths:  map[string]bool{cmdDnf: true, cmdYum: true, cmdSudo: true},
			expect: []string{cmdSudo, cmdDnf, verbInstall, "-y", testRPMPath},
		},
		{
			name: "rpm-yum-fallback", format: system.PackageRPM, path: testRPMPath, sudo: false,
			paths:  map[string]bool{cmdYum: true},
			expect: []string{cmdYum, verbInstall, "-y", testRPMPath},
		},
		{
			name: "rpm-rpm-fallback", format: system.PackageRPM, path: testRPMPath, sudo: false,
			paths:  map[string]bool{system.PackageRPM: true},
			expect: []string{system.PackageRPM, "-Uvh", testRPMPath},
		},
		{
			name: "rpm-no-manager", format: system.PackageRPM, path: testRPMPath,
			paths: map[string]bool{}, expectErr: true,
		},
		{
			// deb paths go through filepath.Abs (apt requires a path to
			// install local files), absolutize the expectation too
			name: "deb-apt", format: system.PackageDeb, path: testDebPath, sudo: true,
			paths:  map[string]bool{"apt": true, cmdSudo: true},
			expect: []string{cmdSudo, "apt", verbInstall, "-y", mustAbs(t, testDebPath)},
		},
		{
			name: "deb-dpkg-fallback", format: system.PackageDeb, path: testDebPath, sudo: false,
			paths:  map[string]bool{cmdDpkg: true},
			expect: []string{cmdDpkg, "-i", mustAbs(t, testDebPath)},
		},
		{
			name: system.PackageApk, format: system.PackageApk, path: "/tmp/d/drop.apk", sudo: false,
			paths:  map[string]bool{system.PackageApk: true},
			expect: []string{system.PackageApk, "add", "--allow-untrusted", "/tmp/d/drop.apk"},
		},
		{
			name: "sudo-missing", format: system.PackageRPM, path: testRPMPath, sudo: true,
			paths: map[string]bool{cmdDnf: true}, expectErr: true,
		},
		{
			name: "unsupported-format", format: "msi", path: "/tmp/d/drop.msi",
			paths: map[string]bool{}, expectErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &fakeRunner{paths: tc.paths}
			argv, err := buildPackageInstallCmd(tc.format, tc.path, tc.sudo, runner.LookPath)
			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, argv)
		})
	}
}

func TestBuildPackageQueryCmd(t *testing.T) {
	t.Parallel()
	allTools := map[string]bool{system.PackageRPM: true, cmdDpkg: true, system.PackageApk: true}
	for _, tc := range []struct {
		name      string
		format    string
		paths     map[string]bool
		expect    []string
		expectErr bool
	}{
		{name: system.PackageRPM, format: system.PackageRPM, paths: allTools, expect: []string{system.PackageRPM, "-q", testAppName}},
		{name: system.PackageDeb, format: system.PackageDeb, paths: allTools, expect: []string{cmdDpkg, "-s", testAppName}},
		{name: system.PackageApk, format: system.PackageApk, paths: allTools, expect: []string{system.PackageApk, "info", "-e", testAppName}},
		{name: "tool-missing", format: system.PackageRPM, paths: map[string]bool{}, expectErr: true},
		{name: "unsupported", format: "dmg", paths: allTools, expectErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &fakeRunner{paths: tc.paths}
			argv, err := buildPackageQueryCmd(tc.format, testAppName, runner.LookPath)
			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, argv)
		})
	}
}

func TestInstallAssetBinary(t *testing.T) {
	t.Parallel()
	writeSource := func(t *testing.T) string {
		t.Helper()
		src := filepath.Join(t.TempDir(), testBinFile)
		require.NoError(t, os.WriteFile(src, []byte("#!/bin/true"), 0o600))
		return src
	}
	artifact := &InstallArtifact{Kind: ArtifactBinary, InstallName: testAppName}
	info := &system.Info{Os: system.OSLinux, Arch: system.ArchAMD64}

	t.Run("writable-dir", func(t *testing.T) {
		t.Parallel()
		binDir := t.TempDir()
		runner := &fakeRunner{paths: map[string]bool{cmdSudo: true}}
		di := &defaultImplementation{runner: runner}
		opts := &GetOptions{BinDir: binDir}
		opts.Listener = &NoopListener{}

		require.NoError(t, di.InstallAsset(opts, info, artifact, writeSource(t)))

		target := filepath.Join(binDir, testAppName)
		st, err := os.Stat(target)
		require.NoError(t, err)
		if runtime.GOOS != system.OSWindows {
			// windows does not preserve unix permission bits
			require.Equal(t, os.FileMode(0o755), st.Mode().Perm())
		}
		require.Empty(t, runner.run, "no command should run when the dir is writable")
	})

	t.Run("non-writable-dir-uses-sudo", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == system.OSWindows {
			t.Skip("directory permissions are not enforced on windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root, no dir is non-writable")
		}
		binDir := filepath.Join(t.TempDir(), "bin")
		require.NoError(t, os.Mkdir(binDir, 0o555)) //nolint:gosec // intentionally non-writable
		runner := &fakeRunner{paths: map[string]bool{cmdSudo: true}}
		di := &defaultImplementation{runner: runner}
		opts := &GetOptions{BinDir: binDir}
		opts.Listener = &NoopListener{}

		src := writeSource(t)
		require.NoError(t, di.InstallAsset(opts, info, artifact, src))
		require.Equal(t, [][]string{
			{cmdSudo, verbInstall, "-m", "0755", src, filepath.Join(binDir, testAppName)},
		}, runner.run)
	})

	t.Run("non-writable-dir-no-sudo", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == system.OSWindows {
			t.Skip("directory permissions are not enforced on windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root, no dir is non-writable")
		}
		binDir := filepath.Join(t.TempDir(), "bin")
		require.NoError(t, os.Mkdir(binDir, 0o555)) //nolint:gosec // intentionally non-writable
		runner := &fakeRunner{paths: map[string]bool{}}
		di := &defaultImplementation{runner: runner}
		opts := &GetOptions{BinDir: binDir}
		opts.Listener = &NoopListener{}

		require.Error(t, di.InstallAsset(opts, info, artifact, writeSource(t)))
		require.Empty(t, runner.run)
	})
}

func TestInstallAssetPackage(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{paths: map[string]bool{cmdDnf: true, cmdSudo: true}}
	di := &defaultImplementation{runner: runner}
	opts := &GetOptions{}
	opts.Listener = &NoopListener{}
	artifact := &InstallArtifact{
		Kind: ArtifactPackage, PackageFormat: system.PackageRPM, InstallName: testAppName,
	}

	require.NoError(t, di.InstallAsset(opts, &system.Info{Os: system.OSLinux}, artifact, testRPMPath))
	require.Len(t, runner.run, 1)
	if os.Geteuid() == 0 {
		require.Equal(t, []string{cmdDnf, verbInstall, "-y", testRPMPath}, runner.run[0])
	} else {
		require.Equal(t, []string{cmdSudo, cmdDnf, verbInstall, "-y", testRPMPath}, runner.run[0])
	}
}

func TestPackageInstalled(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		format    string
		silentErr error
		expect    bool
	}{
		{name: "installed", format: system.PackageRPM, expect: true},
		{name: "not-installed", format: system.PackageRPM, silentErr: errors.New("exit 1"), expect: false},
		{name: "no-format", format: "", expect: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &fakeRunner{
				paths:     map[string]bool{system.PackageRPM: true},
				silentErr: tc.silentErr,
			}
			di := &defaultImplementation{runner: runner}
			require.Equal(t, tc.expect, di.packageInstalled(tc.format, testAppName))
		})
	}
}

func TestDownloadAssetToTmp(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("artifact-data")) //nolint:errcheck
	}))
	defer srv.Close()

	di := &defaultImplementation{}
	opts := &GetOptions{TransferTimeOut: 10}
	opts.computedFilename = testRPMFile
	opts.Listener = &NoopListener{}
	asset := &github.Asset{
		Name:        testRPMFile,
		DownloadURL: srv.URL + "/drop-1.0.0-1.x86_64.rpm",
	}

	path, err := di.DownloadAssetToTmp(opts, asset)
	require.NoError(t, err)
	defer os.RemoveAll(filepath.Dir(path)) //nolint:errcheck

	require.Equal(t, testRPMFile, filepath.Base(path), "tmp file must keep the package extension")
	data, err := os.ReadFile(path) //nolint:gosec // path is a test-controlled tmp file
	require.NoError(t, err)
	require.Equal(t, "artifact-data", string(data))
}

func TestRecordInstall(t *testing.T) {
	t.Parallel()
	content := []byte("artifact-data")
	sum := sha256.Sum256(content)
	wantDigest := hex.EncodeToString(sum[:])

	asset := &github.Asset{
		Host:    github.DefaultHost,
		Org:     testOrg,
		Repo:    testAppName,
		Version: "v0.1.0",
		Name:    testBinFile,
		Os:      system.OSLinux,
		Arch:    system.ArchAMD64,
	}

	for _, tc := range []struct {
		name     string
		artifact *InstallArtifact
		verified bool
		check    func(t *testing.T, r *inventory.Record)
	}{
		{
			name: "binary",
			artifact: &InstallArtifact{
				Kind: ArtifactBinary, Asset: asset, InstallName: testAppName,
			},
			verified: true,
			check: func(t *testing.T, r *inventory.Record) {
				t.Helper()
				require.Equal(t, string(ArtifactBinary), r.Kind)
				require.Equal(t, filepath.Join(testOptBin, testAppName), r.BinPath)
				require.Empty(t, r.PackageFormat)
				require.True(t, r.Verified)
			},
		},
		{
			name: "package-unverified",
			artifact: &InstallArtifact{
				Kind: ArtifactPackage, PackageFormat: system.PackageRPM,
				Asset: asset, InstallName: testAppName,
			},
			verified: false,
			check: func(t *testing.T, r *inventory.Record) {
				t.Helper()
				require.Equal(t, string(ArtifactPackage), r.Kind)
				require.Equal(t, system.PackageRPM, r.PackageFormat)
				require.Empty(t, r.BinPath)
				require.False(t, r.Verified)
			},
		},
		{
			name: "binary-installed-under-another-name",
			artifact: &InstallArtifact{
				Kind: ArtifactBinary, Asset: asset, Name: testAppName, InstallName: "dropper",
			},
			verified: true,
			check: func(t *testing.T, r *inventory.Record) {
				t.Helper()
				require.Equal(t, filepath.Join(testOptBin, "dropper"), r.BinPath,
					"the file lands under its install name")
			},
		},
		{
			name: "archive-install",
			artifact: &InstallArtifact{
				Kind: ArtifactArchive, Asset: asset, Name: testAppName, InstallName: "dropper",
				ArchiveEntry: "drop-1.0/bin/dropper",
			},
			verified: true,
			check: func(t *testing.T, r *inventory.Record) {
				t.Helper()
				require.Equal(t, string(ArtifactArchive), r.Kind)
				require.Equal(t, filepath.Join(testOptBin, "dropper"), r.BinPath)
				require.Equal(t, "drop-1.0/bin/dropper", r.ArchiveEntry)
				require.Empty(t, r.PackageFormat)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			downloaded := filepath.Join(t.TempDir(), testBinFile)
			require.NoError(t, os.WriteFile(downloaded, content, 0o600))

			invPath := filepath.Join(t.TempDir(), "installed.json")
			di := &defaultImplementation{inventoryPath: invPath}
			opts := &GetOptions{BinDir: testOptBin}

			var kept *KeptVerification
			if tc.verified {
				kept = keepResults(t, di, tc.artifact)
			}
			require.NoError(t, di.RecordInstall(opts, tc.artifact, downloaded, kept))

			inv, err := inventory.OpenFile(invPath)
			require.NoError(t, err)
			record := inv.Get("github.com/carabiner-dev/drop#drop")
			require.NotNil(t, record, "records are always keyed by the installable name")
			require.Equal(t, testAppName, record.Name)
			require.Equal(t, "v0.1.0", record.Version)
			require.Equal(t, testBinFile, record.Asset)
			require.Equal(t, map[string]string{algoSHA256: wantDigest}, record.Digest)
			require.False(t, record.InstalledAt.IsZero())
			tc.check(t, record)
		})
	}
}

// TestClassifyCosignStyleRelease locks in that releases shipping multiple
// binary flavors plus metadata files (sigs, SBOMs, certs) select the
// canonical binary and install it under the computed installable name.
func TestClassifyCosignStyleRelease(t *testing.T) {
	t.Parallel()
	inst := &github.Installable{
		Name: "cosign",
		Variants: []*github.Asset{
			{Name: "cosign-linux-amd64", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-linux-amd64-keyless.sig", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-linux-amd64.sig", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-linux-pivkey-pkcs11key-amd64", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-linux-pivkey-pkcs11key-amd64_3.1.1_linux_amd64.sbom.json", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-2.6.0-1.x86_64.rpm", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "cosign-2.6.0-1.x86_64.rpm-keyless.pem", Os: system.OSLinux, Arch: system.ArchAMD64},
		},
	}

	cands := classifyInstallCandidates(inst, system.OSLinux, system.ArchAMD64, system.PackageRPM)

	require.NotNil(t, cands.Binary)
	require.Equal(t, "cosign-linux-amd64", cands.Binary.Asset.GetName(),
		"the canonical binary must win over flavored binaries and metadata files")
	require.Equal(t, "cosign", cands.Binary.Name)
	require.Equal(t, "cosign", cands.Binary.InstallName,
		"binaries must install under the computed installable name")
	require.NotNil(t, cands.Package)
	require.Equal(t, "cosign-2.6.0-1.x86_64.rpm", cands.Package.Asset.GetName())
}

func TestIsMetadataFile(t *testing.T) {
	t.Parallel()
	for file, expect := range map[string]bool{
		"cosign-linux-amd64":                 false,
		"cosign-windows-amd64.exe":           false,
		"drop-1.0.0-1.x86_64.rpm":            false,
		"cosign-linux-amd64.sig":             true,
		"cosign-linux-amd64-keyless.SIG":     true,
		"cosign_3.1.1_linux_amd64.sbom.json": true,
		"checksums.txt":                      true,
		"release.pem":                        true,
		"slsa.intoto.jsonl":                  true,
		"artifact.sigstore":                  true,
	} {
		require.Equal(t, expect, isMetadataFile(file), file)
	}
}

// TestClassifyGoreleaserStyleRelease checks that releases shipping Linux app
// bundles (flatpak, snap, AppImage) next to a tarball never mistake the
// bundle for a bare binary and install from the archive instead.
func TestClassifyGoreleaserStyleRelease(t *testing.T) {
	t.Parallel()
	inst := &github.Installable{
		Name: "goreleaser",
		Variants: []*github.Asset{
			{Name: "goreleaser_2.18.1_linux_amd64.flatpak", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "goreleaser_2.18.1_linux_amd64.snap", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "goreleaser_2.18.1_linux_amd64.AppImage", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "goreleaser_Linux_x86_64.tar.gz", Os: system.OSLinux, Arch: system.ArchAMD64},
			{Name: "goreleaser_Linux_x86_64.tar.gz.sbom.json", Os: system.OSLinux, Arch: system.ArchAMD64},
		},
	}

	cands := classifyInstallCandidates(inst, system.OSLinux, system.ArchAMD64, system.PackageRPM)

	require.Nil(t, cands.Binary, "app bundles must never be classified as bare binaries")
	require.Nil(t, cands.Package)
	require.True(t, cands.HasOtherPkg)
	require.NotNil(t, cands.Archive)
	require.Equal(t, "goreleaser_Linux_x86_64.tar.gz", cands.Archive.Asset.GetName())

	artifact, err := decideArtifact(cands, &GetOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, ArtifactArchive, artifact.Kind)
}

func TestApplyPreviousInstall(t *testing.T) {
	t.Parallel()
	archiveRecord := &inventory.Record{
		Name: testAppName, Version: "v1.0.0", Kind: string(ArtifactArchive),
		BinPath: "/opt/bin/drop", ArchiveEntry: "drop-1.0/bin/drop",
	}
	for _, tc := range []struct {
		name        string
		record      *inventory.Record
		opts        GetOptions
		expectErr   error
		expectType  string
		expectEntry string
	}{
		{name: "not-installed", record: nil, opts: GetOptions{}},
		{
			name: "installed-refused", record: &inventory.Record{Name: testAppName, Version: "v1.0.0", Kind: string(ArtifactBinary)},
			opts: GetOptions{}, expectErr: ErrAlreadyInstalled,
		},
		{
			name: "reinstall-binary-defaults", record: &inventory.Record{Name: testAppName, Kind: string(ArtifactBinary)},
			opts: GetOptions{Reinstall: true}, expectType: "b",
		},
		{
			name: "reinstall-package-defaults", record: &inventory.Record{Name: testAppName, Kind: string(ArtifactPackage)},
			opts: GetOptions{Reinstall: true}, expectType: "p",
		},
		{
			name: "reinstall-archive-defaults", record: archiveRecord,
			opts: GetOptions{Reinstall: true}, expectType: "a", expectEntry: "drop-1.0/bin/drop",
		},
		{
			name: "reinstall-explicit-type-wins", record: archiveRecord,
			opts: GetOptions{Reinstall: true, DownloadType: "b"}, expectType: "b", expectEntry: "",
		},
		{
			name: "reinstall-explicit-entry-wins", record: archiveRecord,
			opts: GetOptions{Reinstall: true, ArchiveEntry: "other/drop"}, expectType: "a", expectEntry: "other/drop",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			err := applyPreviousInstall(&opts, tc.record, "v2.0.0")
			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				require.ErrorContains(t, err, "drop v1.0.0 is already installed")
				require.Nil(t, opts.previous)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.record, opts.previous)
			require.Equal(t, tc.expectType, opts.DownloadType)
			require.Equal(t, tc.expectEntry, opts.ArchiveEntry)
		})
	}
}

func TestStaleInstall(t *testing.T) {
	t.Parallel()
	binary := &InstallArtifact{Kind: ArtifactBinary, InstallName: testAppName}
	archive := &InstallArtifact{Kind: ArtifactArchive, InstallName: testAppName}
	pkg := &InstallArtifact{Kind: ArtifactPackage, InstallName: testAppName}
	for _, tc := range []struct {
		name     string
		previous *inventory.Record
		artifact *InstallArtifact
		binDir   string
		expect   bool
	}{
		{name: "first-install", previous: nil, artifact: binary, binDir: testOptBin},
		{name: "package-to-package", previous: &inventory.Record{Kind: string(ArtifactPackage)}, artifact: pkg},
		{name: "package-to-binary", previous: &inventory.Record{Kind: string(ArtifactPackage)}, artifact: binary, binDir: testOptBin, expect: true},
		{name: "package-to-archive", previous: &inventory.Record{Kind: string(ArtifactPackage)}, artifact: archive, binDir: testOptBin, expect: true},
		{name: "binary-to-package", previous: &inventory.Record{Kind: string(ArtifactBinary), BinPath: "/opt/bin/drop"}, artifact: pkg, expect: true},
		{name: "binary-same-path", previous: &inventory.Record{Kind: string(ArtifactBinary), BinPath: filepath.Join(testOptBin, testAppName)}, artifact: binary, binDir: testOptBin},
		{name: "binary-to-archive-same-path", previous: &inventory.Record{Kind: string(ArtifactBinary), BinPath: filepath.Join(testOptBin, testAppName)}, artifact: archive, binDir: testOptBin},
		{name: "binary-moved-dir", previous: &inventory.Record{Kind: string(ArtifactBinary), BinPath: filepath.Join(testOptBin, testAppName)}, artifact: binary, binDir: "/usr/local/bin", expect: true},
		{name: "binary-without-path", previous: &inventory.Record{Kind: string(ArtifactBinary)}, artifact: pkg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, staleInstall(tc.previous, tc.artifact, tc.binDir))
		})
	}
}

func TestBuildPackageRemoveCmd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		format    string
		sudo      bool
		paths     map[string]bool
		expect    []string
		expectErr bool
	}{
		{
			name: "rpm-dnf-sudo", format: system.PackageRPM, sudo: true,
			paths:  map[string]bool{cmdDnf: true, cmdYum: true, cmdSudo: true},
			expect: []string{cmdSudo, cmdDnf, verbRemove, "-y", testAppName},
		},
		{
			name: "rpm-yum-fallback", format: system.PackageRPM,
			paths: map[string]bool{cmdYum: true}, expect: []string{cmdYum, verbRemove, "-y", testAppName},
		},
		{
			name: "rpm-rpm-fallback", format: system.PackageRPM,
			paths: map[string]bool{cmdRPM: true}, expect: []string{cmdRPM, "-e", testAppName},
		},
		{name: "rpm-no-manager", format: system.PackageRPM, paths: map[string]bool{}, expectErr: true},
		{
			name: "deb-apt", format: system.PackageDeb,
			paths: map[string]bool{cmdApt: true, cmdDpkg: true}, expect: []string{cmdApt, verbRemove, "-y", testAppName},
		},
		{
			name: "deb-dpkg-fallback", format: system.PackageDeb,
			paths: map[string]bool{cmdDpkg: true}, expect: []string{cmdDpkg, "-r", testAppName},
		},
		{
			name: "apk", format: system.PackageApk,
			paths: map[string]bool{cmdApk: true}, expect: []string{cmdApk, "del", testAppName},
		},
		{name: "sudo-missing", format: system.PackageApk, sudo: true, paths: map[string]bool{cmdApk: true}, expectErr: true},
		{name: "unsupported", format: system.PackageDmg, paths: map[string]bool{}, expectErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &fakeRunner{paths: tc.paths}
			argv, err := buildPackageRemoveCmd(tc.format, testAppName, tc.sudo, runner.LookPath)
			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, argv)
		})
	}
}

func TestRemoveInstalledPackage(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{paths: map[string]bool{cmdDnf: true, cmdSudo: true}}
	di := &defaultImplementation{runner: runner}
	opts := &GetOptions{}
	opts.Listener = &NoopListener{}
	record := &inventory.Record{
		Name: testAppName, Kind: string(ArtifactPackage), PackageFormat: system.PackageRPM,
	}

	require.NoError(t, di.RemoveInstalled(opts, record))
	require.Len(t, runner.run, 1)
	if os.Geteuid() == 0 {
		require.Equal(t, []string{cmdDnf, verbRemove, "-y", testAppName}, runner.run[0])
	} else {
		require.Equal(t, []string{cmdSudo, cmdDnf, verbRemove, "-y", testAppName}, runner.run[0])
	}

	runner.runErr = errors.New("dnf failed")
	require.ErrorContains(t, di.RemoveInstalled(opts, record), "removing rpm package")
}

func TestRemoveInstalledBinary(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{paths: map[string]bool{cmdSudo: true}}
	di := &defaultImplementation{runner: runner}
	opts := &GetOptions{}
	opts.Listener = &NoopListener{}

	binPath := filepath.Join(t.TempDir(), testAppName)
	require.NoError(t, os.WriteFile(binPath, []byte("old"), 0o755)) //nolint:gosec

	for _, kind := range []ArtifactKind{ArtifactBinary, ArtifactArchive} {
		record := &inventory.Record{Name: testAppName, Kind: string(kind), BinPath: binPath}
		require.NoError(t, os.WriteFile(binPath, []byte("old"), 0o755)) //nolint:gosec
		require.NoError(t, di.RemoveInstalled(opts, record))
		require.NoFileExists(t, binPath, "writable directories are cleaned directly")
		require.Empty(t, runner.run, "no sudo when the directory is writable")

		// A binary that is already gone is not an error
		require.NoError(t, di.RemoveInstalled(opts, record))
	}

	// Records without a path have nothing to remove
	require.NoError(t, di.RemoveInstalled(opts, &inventory.Record{Name: testAppName, Kind: string(ArtifactBinary)}))
	require.Error(t, di.RemoveInstalled(opts, &inventory.Record{Name: testAppName, Kind: "other"}))
}

func TestFindInstallable(t *testing.T) {
	t.Parallel()
	inst := func(name string, variants ...*github.Asset) *github.Installable {
		return &github.Installable{Name: name, Variants: variants}
	}
	linux := &github.Asset{Name: "x-linux-amd64.tar.gz", Os: system.OSLinux, Arch: system.ArchAMD64}
	darwin := &github.Asset{Name: "x-darwin-arm64.tar.gz", Os: system.OSDarwin, Arch: system.ArchArm64}
	// A variant whose architecture was not recognized (leaked into the name)
	noArch := &github.Asset{Name: "x-2.0-loongarch64-unknown-linux.tar.gz", Os: system.OSLinux}
	spec := func(name string) *github.Asset {
		return &github.Asset{Host: github.DefaultHost, Org: "atomdrift-project", Repo: "scan", Name: name}
	}

	for _, tc := range []struct {
		name      string
		assets    []github.AssetDataProvider
		spec      *github.Asset
		expect    string // installable name, "" = nil
		expectErr error
	}{
		{
			name:   "named-after-repo",
			assets: []github.AssetDataProvider{inst("atomscan", linux), inst("scan", linux)},
			spec:   spec(""), expect: "scan",
		},
		{
			name:   "explicit-name",
			assets: []github.AssetDataProvider{inst("atomscan", linux), inst("scan", linux)},
			spec:   spec("atomscan"), expect: "atomscan",
		},
		{
			name:   "explicit-name-never-guessed",
			assets: []github.AssetDataProvider{inst("atomscan", linux)},
			spec:   spec("other"), expect: "",
		},
		{
			name:   "fallback-to-only-installable-for-platform",
			assets: []github.AssetDataProvider{inst("atomscan", linux, darwin), inst("atomscan-2.0-loongarch64-unknown", noArch), &github.Asset{Name: "SHA256SUMS"}},
			spec:   spec(""), expect: "atomscan",
		},
		{
			name:   "no-installable-for-platform",
			assets: []github.AssetDataProvider{inst("atomscan", darwin)},
			spec:   spec(""), expect: "",
		},
		{
			name:   "ambiguous",
			assets: []github.AssetDataProvider{inst("atomscan", linux), inst("atomctl", linux)},
			spec:   spec(""), expectErr: ErrAmbiguousInstallable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			found, err := findInstallable(tc.assets, tc.spec, system.OSLinux, system.ArchAMD64)
			if tc.expectErr != nil {
				require.ErrorIs(t, err, tc.expectErr)
				require.ErrorContains(t, err, "atomscan, atomctl")
				require.ErrorContains(t, err, "github.com/atomdrift-project/scan#<name>")
				return
			}
			require.NoError(t, err)
			if tc.expect == "" {
				require.Nil(t, found)
				return
			}
			require.NotNil(t, found)
			require.Equal(t, tc.expect, found.GetName())
		})
	}
}

// TestCopyFileReplacesRunningBinary checks that installing over an executable
// that is running succeeds: drop updating itself must not fail with "text
// file busy".
func TestCopyFileReplacesRunningBinary(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("running executables are replaced through a rename on windows; covered by TestCopyFileReplacesExisting")
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary available")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "app")
	require.NoError(t, copyFile(sleepBin, target, 0o755))

	// Run the installed binary so its text is busy. On Linux, a concurrent
	// fork can briefly inherit the copy's writable descriptor before exec
	// closes it. Retry only ETXTBSY while that descriptor is still open.
	var cmd *exec.Cmd
	var startErr error
	require.Eventually(t, func() bool {
		cmd = exec.CommandContext(t.Context(), target, "30")
		startErr = cmd.Start()
		return !errors.Is(startErr, syscall.ETXTBSY)
	}, 5*time.Second, 10*time.Millisecond, "copied executable remained busy")
	require.NoError(t, startErr)
	t.Cleanup(func() {
		if err := cmd.Process.Kill(); err != nil {
			t.Logf("killing test process: %v", err)
		}
		_, _ = cmd.Process.Wait() //nolint:errcheck // the process was killed
	})

	// Installing a new version over it must succeed
	newer := filepath.Join(dir, "newer")
	require.NoError(t, os.WriteFile(newer, []byte("#!/bin/sh\necho newer\n"), 0o755)) //nolint:gosec
	require.NoError(t, copyFile(newer, target, 0o755))

	data, err := os.ReadFile(target) //nolint:gosec // path built from t.TempDir
	require.NoError(t, err)
	require.Equal(t, "#!/bin/sh\necho newer\n", string(data))
	leftovers, err := filepath.Glob(filepath.Join(dir, ".app.*"))
	require.NoError(t, err)
	require.Empty(t, leftovers, "no temporary files are left behind")
}

func TestCopyFileReplacesExisting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(src, []byte("new"), 0o600))
	require.NoError(t, os.WriteFile(dst, []byte("old"), 0o600))

	require.NoError(t, copyFile(src, dst, 0o700))
	data, err := os.ReadFile(dst) //nolint:gosec // path built from t.TempDir
	require.NoError(t, err)
	require.Equal(t, "new", string(data))
	info, err := os.Stat(dst)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the requested mode is applied")
	}
	require.NoFileExists(t, dst+".old")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "only src and dst remain")
}

// The version the tests below record as installed, another one, and the
// entry of an archive an installed file was extracted from.
const (
	installedVersion = "v1.0.0"
	otherVersion     = "v2.0.0"
	installedEntry   = "drop-1.0/bin/drop"
	installedHost    = "github.com"
)

// The record keeps the digest of the file as it landed in the system. For an
// archive that is the file extracted from it, not the archive that was
// verified.
func TestRecordInstallFileDigest(t *testing.T) {
	t.Parallel()
	asset := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile}
	digest := func(data string) string {
		sum := sha256.Sum256([]byte(data))
		return hex.EncodeToString(sum[:])
	}

	for _, tc := range []struct {
		name      string
		artifact  *InstallArtifact
		installed string
	}{
		{"binary", &InstallArtifact{Kind: ArtifactBinary, Asset: asset, InstallName: testAppName}, "the artifact"},
		{
			"archive", &InstallArtifact{
				Kind: ArtifactArchive, Asset: asset, InstallName: testAppName, ArchiveEntry: installedEntry,
			}, "the file extracted from it",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			downloaded := filepath.Join(t.TempDir(), testBinFile)
			require.NoError(t, os.WriteFile(downloaded, []byte("the artifact"), 0o600))
			binDir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(binDir, testAppName), []byte(tc.installed), 0o700)) //nolint:gosec // an installed binary

			invPath := filepath.Join(t.TempDir(), "installed.json")
			di := &defaultImplementation{inventoryPath: invPath}
			require.NoError(t, di.RecordInstall(&GetOptions{BinDir: binDir}, tc.artifact, downloaded, keepResults(t, di, tc.artifact)))

			inv, err := inventory.OpenFile(invPath)
			require.NoError(t, err)
			record := inv.Get("github.com/carabiner-dev/drop#drop")
			require.NotNil(t, record)
			require.Equal(t, map[string]string{algoSHA256: digest("the artifact")}, record.Digest)
			require.Equal(t, map[string]string{algoSHA256: digest(tc.installed)}, record.FileDigest)
			require.Equal(t, record.FileDigest, record.InstalledDigest())
		})
	}
}

// Installing what is already installed: see applyPreviousInstall.
func TestApplyPreviousInstallSameVersion(t *testing.T) {
	t.Parallel()
	installed := []byte("the file that was installed")
	sum := sha256.Sum256(installed)
	digest := map[string]string{algoSHA256: hex.EncodeToString(sum[:])}

	// file writes a file to check a record against and returns its path
	file := func(t *testing.T, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), testAppName)
		require.NoError(t, os.WriteFile(path, data, 0o700)) //nolint:gosec // an installed binary
		return path
	}

	for _, tc := range []struct {
		name      string
		record    func(t *testing.T) *inventory.Record
		version   string
		expectErr error
		message   string
	}{
		{
			name: "intact",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactBinary), BinPath: file(t, installed), FileDigest: digest}
			},
			version: installedVersion, expectErr: errUpToDate,
		},
		{
			name: "modified",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactBinary), BinPath: file(t, []byte("something else")), FileDigest: digest}
			},
			version: installedVersion, expectErr: ErrInstallModified, message: "is not the file that was installed",
		},
		{
			name: "missing",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{
					Kind: string(ArtifactBinary), BinPath: filepath.Join(t.TempDir(), "gone"), FileDigest: digest,
				}
			},
			version: installedVersion, expectErr: ErrInstallModified, message: "is missing",
		},
		{
			// A binary recorded before the digest of the installed file
			// was kept is checked against the digest of its artifact.
			name: "binary-recorded-without-file-digest",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactBinary), BinPath: file(t, []byte("something else")), Digest: digest}
			},
			version: installedVersion, expectErr: ErrInstallModified,
		},
		{
			// An archive recorded then has the digest of the archive only:
			// there is nothing to check the extracted file against.
			name: "archive-recorded-without-file-digest",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactArchive), BinPath: file(t, []byte("anything")), Digest: digest}
			},
			version: installedVersion, expectErr: errUpToDate,
		},
		{
			name: "package",
			record: func(*testing.T) *inventory.Record {
				return &inventory.Record{Kind: string(ArtifactPackage), PackageFormat: system.PackageRPM, Digest: digest}
			},
			version: installedVersion, expectErr: errUpToDate,
		},
		{
			// Another version is not checked at all: installing does not upgrade
			name: "another-version",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactBinary), BinPath: filepath.Join(t.TempDir(), "gone"), FileDigest: digest}
			},
			version: otherVersion, expectErr: ErrAlreadyInstalled,
		},
		{
			name: "version-unknown",
			record: func(t *testing.T) *inventory.Record {
				t.Helper()
				return &inventory.Record{Kind: string(ArtifactBinary), BinPath: file(t, installed), FileDigest: digest}
			},
			version: "", expectErr: ErrAlreadyInstalled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			record := tc.record(t)
			record.Name, record.Version = testAppName, installedVersion
			opts := GetOptions{}
			err := applyPreviousInstall(&opts, record, tc.version)
			require.ErrorIs(t, err, tc.expectErr)
			if tc.message != "" {
				require.ErrorContains(t, err, tc.message)
			}
			require.Nil(t, opts.previous)

			// Reinstalling on request does not look at what is installed
			opts = GetOptions{Reinstall: true}
			require.NoError(t, applyPreviousInstall(&opts, record, tc.version))
			require.Equal(t, record, opts.previous)
		})
	}
}

// recordingListener keeps the events it is told about.
type recordingListener struct{ events []*Event }

func (l *recordingListener) HandleEvent(e *Event) { l.events = append(l.events, e) }

// When the version being installed is already installed and its file is the
// one that was installed, selecting what to install ends with the record of
// that installation, for the caller to verify it again.
func TestPreviousInstallUpToDate(t *testing.T) {
	t.Parallel()
	installed := []byte("the file that was installed")
	sum := sha256.Sum256(installed)
	spec := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName}

	path := filepath.Join(t.TempDir(), testAppName)
	require.NoError(t, os.WriteFile(path, installed, 0o700)) //nolint:gosec // an installed binary

	invPath := filepath.Join(t.TempDir(), "installed.json")
	inv, err := inventory.OpenFile(invPath)
	require.NoError(t, err)
	inv.Add(&inventory.Record{
		Host: spec.Host, Org: spec.Org, Repo: spec.Repo, Name: testAppName, Version: installedVersion,
		Kind: string(ArtifactBinary), BinPath: path,
		FileDigest: map[string]string{algoSHA256: hex.EncodeToString(sum[:])},
	})
	require.NoError(t, inv.Save())

	di := &defaultImplementation{inventoryPath: invPath}
	err = di.previousInstall(&GetOptions{}, spec, testAppName, installedVersion)
	require.ErrorIs(t, err, errUpToDate)
	var found *installedError
	require.ErrorAs(t, err, &found)
	require.Equal(t, testAppName, found.record.Name)
	require.Equal(t, path, found.record.BinPath)

	// Another version is not that
	err = di.previousInstall(&GetOptions{}, spec, testAppName, otherVersion)
	require.ErrorIs(t, err, ErrAlreadyInstalled)
	require.NotErrorIs(t, err, errUpToDate)
}

// selectOnly is an installer that only gets as far as selecting what to
// install: anything after that panics on the nil implementation it embeds.
type selectOnly struct {
	installerImplementation
	err error
}

func (*selectOnly) GetSystemInfo(*Options) (*system.Info, error) { return &system.Info{}, nil }

func (s *selectOnly) SelectInstallArtifact(*GetOptions, *github.Client, *system.Info, github.AssetDataProvider) (*InstallArtifact, error) {
	return nil, s.err
}

// Installing what is already installed succeeds without doing anything: no
// policy is fetched, nothing is downloaded. Finding another version, or a
// file that is no longer the one installed, fails.
func TestInstallAlreadyInstalled(t *testing.T) {
	t.Parallel()
	spec := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName}
	for _, tc := range []struct {
		name   string
		found  error
		expect error
	}{
		{"up-to-date", errUpToDate, nil},
		{"another-version", ErrAlreadyInstalled, ErrAlreadyInstalled},
		{"modified", ErrInstallModified, ErrInstallModified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dropper := &Dropper{impl: &selectOnly{err: tc.found}}
			err := dropper.Install(spec)
			if tc.expect == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.expect)
		})
	}
}

// evidenceResults returns the results of a verification that carry the
// attestation they were reached on.
func evidenceResults() *papi.ResultSet {
	return &papi.ResultSet{
		Status:  papi.StatusPASS,
		Subject: &gointoto.ResourceDescriptor{Name: testBinFile, Digest: map[string]string{algoSHA256: "bb"}},
		Results: []*papi.Result{{
			Status: papi.StatusPASS,
			EvalResults: []*papi.EvalResult{{
				Id: "provenance", Status: papi.StatusPASS,
				Statements: []*papi.StatementRef{{
					Type: "https://slsa.dev/provenance/v1",
					Attestation: &gointoto.ResourceDescriptor{
						Uri:       "release:carabiner-dev/drop@" + testVersion,
						Digest:    map[string]string{algoSHA256: "aa"},
						Content:   []byte(`{"the":"provenance"}`),
						MediaType: "application/vnd.in-toto+json",
					},
				}},
			}},
		}},
	}
}

// keepResults keeps the results of a verification for an artifact about to
// be installed.
func keepResults(t *testing.T, di *defaultImplementation, artifact *InstallArtifact) *KeptVerification {
	t.Helper()
	kept, err := di.KeepVerification(&GetOptions{}, artifact, evidenceResults())
	require.NoError(t, err)
	return kept
}

// The results of the verification an artifact passed are kept next to the
// inventory before it is installed, with the evidence they carry, and become
// part of the record when the installation is recorded. They go when the
// app is installed again or removed.
func TestRecordInstallKeepsVerification(t *testing.T) {
	t.Parallel()
	asset := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile}
	artifact := &InstallArtifact{Kind: ArtifactBinary, Asset: asset, InstallName: testAppName}
	downloaded := filepath.Join(t.TempDir(), testBinFile)
	require.NoError(t, os.WriteFile(downloaded, []byte("the artifact"), 0o600))

	dir := t.TempDir()
	invPath := filepath.Join(dir, "installed.json")
	di := &defaultImplementation{inventoryPath: invPath}
	opts := &GetOptions{BinDir: t.TempDir()}
	recorded := func() *inventory.Record {
		t.Helper()
		inv, err := inventory.OpenFile(invPath)
		require.NoError(t, err)
		record := inv.Get("github.com/carabiner-dev/drop#drop")
		require.NotNil(t, record)
		return record
	}
	path := filepath.Join(dir, "verifications", "github.com", "carabiner-dev", "drop", "drop.intoto.json")

	// Kept, the results are on disk but in no record yet
	kept := keepResults(t, di, artifact)
	require.NoFileExists(t, path)
	require.FileExists(t, path+pendingSuffix)

	require.NoError(t, di.RecordInstall(opts, artifact, downloaded, kept))
	record := recorded()
	require.True(t, record.Verified)
	require.NotNil(t, record.Verification)
	require.Equal(t, "verifications/github.com/carabiner-dev/drop/drop.intoto.json", record.Verification.Path)
	require.NoFileExists(t, path+pendingSuffix)

	// The file is an attestation of the results, with the evidence in it
	data, err := os.ReadFile(path) //nolint:gosec // a file the test just had written
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	require.Equal(t, map[string]string{algoSHA256: hex.EncodeToString(sum[:])}, record.Verification.Digest)
	require.Contains(t, string(data), "https://carabiner.dev/ampel/resultset/v0")
	require.Contains(t, string(data), base64.StdEncoding.EncodeToString([]byte(`{"the":"provenance"}`)))

	// Results kept for an installation that does not happen are discarded,
	// and those of the installation there is stay as they were.
	kept = keepResults(t, di, artifact)
	require.FileExists(t, path+pendingSuffix)
	kept.Discard()
	require.NoFileExists(t, path+pendingSuffix)
	still, err := os.ReadFile(path) //nolint:gosec // a file the test just had written
	require.NoError(t, err)
	require.Equal(t, data, still)
	require.Error(t, di.RecordInstall(opts, artifact, downloaded, kept), "discarded results cannot be recorded")
	kept.Discard()
	(*KeptVerification)(nil).Discard()

	// Installed again without verifying: the record says so and the results
	// of the previous installation, which are about another artifact, go.
	require.NoError(t, di.RecordInstall(opts, artifact, downloaded, nil))
	record = recorded()
	require.False(t, record.Verified)
	require.Nil(t, record.Verification)
	require.NoFileExists(t, path)

	// And they go with the record when the app is forgotten
	require.NoError(t, di.RecordInstall(opts, artifact, downloaded, keepResults(t, di, artifact)))
	require.FileExists(t, path)
	require.NoError(t, di.ForgetInstall(opts, &inventory.Record{
		Host: asset.Host, Org: asset.Org, Repo: asset.Repo, Name: testAppName,
	}))
	require.NoFileExists(t, path)
}

// Results that cannot be kept are an error, with nothing left behind.
func TestKeepVerificationErrors(t *testing.T) {
	t.Parallel()
	asset := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile}
	artifact := &InstallArtifact{Kind: ArtifactBinary, Asset: asset, InstallName: testAppName}
	dir := t.TempDir()
	di := &defaultImplementation{inventoryPath: filepath.Join(dir, "installed.json")}

	_, err := di.KeepVerification(&GetOptions{}, artifact, nil)
	require.Error(t, err)

	// Results the attester refuses: they name no subject
	_, err = di.KeepVerification(&GetOptions{}, artifact, &papi.ResultSet{Status: papi.StatusPASS})
	require.ErrorContains(t, err, "writing verification results")
	require.NoFileExists(t, filepath.Join(
		dir, "verifications", "github.com", "carabiner-dev", "drop", "drop.intoto.json"+pendingSuffix,
	))

	// Nowhere to write them: a file sits where the directory would be
	require.NoError(t, os.WriteFile(filepath.Join(dir, "blocked"), []byte("x"), 0o600))
	blocked := &defaultImplementation{inventoryPath: filepath.Join(dir, "blocked", "installed.json")}
	_, err = blocked.KeepVerification(&GetOptions{}, artifact, evidenceResults())
	require.Error(t, err)
}

// The steps of an installation, as installSteps names them.
const (
	stepVerify  = "verify"
	stepKeep    = "keep"
	stepInstall = "install-asset"
	stepRecord  = "record"
)

// installSteps is an installer that records the steps of an installation as
// they are taken and fails the one it is told to. Any step it does not
// implement panics on the nil implementation it embeds.
type installSteps struct {
	installerImplementation
	fail      string
	steps     []string
	discarded func() bool

	// noPolicies has no policies published for the artifact, and verdict
	// is how its verification ends when it is not nil: the artifact fails
	// with it.
	noPolicies bool
	verdict    error
	// recorded tells if the installation was recorded with the results of
	// a verification.
	recorded *bool
}

var errStep = errors.New("step failed")

func (s *installSteps) step(name string) error {
	s.steps = append(s.steps, name)
	if s.fail == name {
		return errStep
	}
	return nil
}

func (*installSteps) GetSystemInfo(*Options) (*system.Info, error) { return &system.Info{}, nil }

func (*installSteps) SelectInstallArtifact(*GetOptions, *github.Client, *system.Info, github.AssetDataProvider) (*InstallArtifact, error) {
	return &InstallArtifact{
		Kind:  ArtifactBinary,
		Asset: &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile},
		Name:  testAppName, InstallName: testAppName,
	}, nil
}

func (s *installSteps) FetchPolicies(*Options, github.AssetDataProvider) ([]*papi.PolicySet, error) {
	if s.noPolicies {
		return nil, nil
	}
	return []*papi.PolicySet{{}}, nil
}

func (*installSteps) DownloadAssetToTmp(*GetOptions, github.AssetDataProvider) (string, error) {
	dir, err := os.MkdirTemp("", "drop-test-")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, testBinFile), nil
}

func (s *installSteps) VerifyAsset(*Options, []*papi.PolicySet, github.AssetDataProvider, string) (bool, *papi.ResultSet, error) {
	if err := s.step(stepVerify); err != nil {
		return true, evidenceResults(), err
	}
	switch {
	case s.verdict == nil:
		return true, evidenceResults(), nil
	case errors.Is(s.verdict, ErrNoPolicyApplies):
		return false, evidenceResults(), ErrNoPolicyApplies
	default:
		return false, evidenceResults(), nil
	}
}

func (s *installSteps) KeepVerification(*GetOptions, *InstallArtifact, *papi.ResultSet) (*KeptVerification, error) {
	if err := s.step(stepKeep); err != nil {
		return nil, err
	}
	pending := filepath.Join(os.TempDir(), "drop-test-pending-"+strconv.Itoa(os.Getpid())+"-"+s.fail)
	if err := os.WriteFile(pending, []byte("{}"), 0o600); err != nil {
		return nil, err
	}
	s.discarded = func() bool {
		_, err := os.Stat(pending)
		return errors.Is(err, os.ErrNotExist)
	}
	return &KeptVerification{pending: pending, final: pending + ".final"}, nil
}

func (s *installSteps) InstallAsset(*GetOptions, *system.Info, *InstallArtifact, string) error {
	return s.step(stepInstall)
}

func (s *installSteps) RecordInstall(_ *GetOptions, _ *InstallArtifact, _ string, kept *KeptVerification) error {
	if err := s.step(stepRecord); err != nil {
		return err
	}
	verified := kept != nil
	s.recorded = &verified
	kept.Discard()
	return nil
}

// The verification results are kept before anything is installed, and an
// installation that cannot be kept track of fails: nothing is installed
// when they cannot be kept, and failing to record it is an error.
func TestInstallKeepsTrack(t *testing.T) {
	t.Parallel()
	spec := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName}
	for _, tc := range []struct {
		fail    string
		steps   []string
		message string
	}{
		{"", []string{stepVerify, stepKeep, stepInstall, stepRecord}, ""},
		{stepKeep, []string{stepVerify, stepKeep}, "nothing was installed"},
		{stepInstall, []string{stepVerify, stepKeep, stepInstall}, "installing asset"},
		{stepRecord, []string{stepVerify, stepKeep, stepInstall, stepRecord}, "recording the installation failed"},
	} {
		t.Run("fail-"+tc.fail, func(t *testing.T) {
			t.Parallel()
			impl := &installSteps{fail: tc.fail}
			dropper := &Dropper{impl: impl}
			err := dropper.Install(spec)
			require.Equal(t, tc.steps, impl.steps)
			if tc.fail == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errStep)
			require.ErrorContains(t, err, tc.message)
			// Results kept for an installation that failed are not left behind
			if impl.discarded != nil {
				require.True(t, impl.discarded(), "the kept results were not discarded")
			}
		})
	}
}

// A record cannot make drop touch a file outside of where the verification
// results are kept.
func TestVerificationPath(t *testing.T) {
	t.Parallel()
	inv, err := inventory.OpenFile(filepath.Join(t.TempDir(), "installed.json"))
	require.NoError(t, err)
	for path, ok := range map[string]bool{
		"verifications/github.com/org/repo/app.intoto.json": true,
		"verifications/../installed.json":                   false,
		"../outside.json":                                   false,
		"/etc/passwd":                                       false,
		"elsewhere/app.intoto.json":                         false,
		"":                                                  false,
	} {
		got := verificationPath(inv, &inventory.Record{Verification: &inventory.Verification{Path: path}})
		require.Equal(t, ok, got != "", path)
	}
	require.Empty(t, verificationPath(inv, &inventory.Record{}))
}

func TestPathSegment(t *testing.T) {
	t.Parallel()
	for name, expect := range map[string]string{
		testAppName: testAppName, "a/b": "a_b", `a\b`: "a_b", "c:d": "c_d", "": "_", ".": "_", "..": "_",
	} {
		require.Equal(t, expect, pathSegment(name), name)
	}
}

// installedOnly is an installer that finds the version being installed
// already installed and verifies it again as it is told to. Any other step
// panics on the nil implementation it embeds.
type installedOnly struct {
	installerImplementation
	record   *inventory.Record
	policies []*papi.PolicySet
	ok       bool
	err      error
	calls    []string
}

func (*installedOnly) GetSystemInfo(*Options) (*system.Info, error) { return &system.Info{}, nil }

func (i *installedOnly) SelectInstallArtifact(*GetOptions, *github.Client, *system.Info, github.AssetDataProvider) (*InstallArtifact, error) {
	return nil, &installedError{record: i.record}
}

func (i *installedOnly) FetchPolicies(_ *Options, asset github.AssetDataProvider) ([]*papi.PolicySet, error) {
	i.calls = append(i.calls, "policies:"+asset.GetRepo()+"@"+asset.GetVersion())
	return i.policies, nil
}

func (i *installedOnly) VerifyInstalled(*Options, []*papi.PolicySet, *inventory.Record) (bool, *papi.ResultSet, error) {
	i.calls = append(i.calls, stepVerify)
	return i.ok, nil, i.err
}

// Installing the version that is already installed verifies it again with
// the policies as they are published now, and installs nothing. It fails
// when the artifact no longer passes.
func TestInstallVerifiesInstalledAgain(t *testing.T) {
	t.Parallel()
	spec := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName}
	record := func(kept bool) *inventory.Record {
		r := &inventory.Record{
			Host: installedHost, Org: testOrg, Repo: testAppName, Name: testAppName, Version: installedVersion,
			Kind: string(ArtifactPackage),
		}
		if kept {
			r.Verified = true
			r.Verification = &inventory.Verification{Path: "verifications/x.intoto.json"}
		}
		return r
	}
	// verifiedRecord is of an app installed verified before the results of
	// a verification were kept.
	verifiedRecord := func() *inventory.Record {
		r := record(false)
		r.Verified = true
		return r
	}
	policies := []*papi.PolicySet{{}}
	const verifiedAgain, notVerified = "true", "false"
	fetched := "policies:" + testAppName + "@" + installedVersion

	for _, tc := range []struct {
		name     string
		impl     *installedOnly
		insecure bool
		calls    []string
		expect   error
		verified string
		reason   string
	}{
		{
			name:  "passes-again",
			impl:  &installedOnly{record: record(true), policies: policies, ok: true},
			calls: []string{fetched, stepVerify}, verified: verifiedAgain, reason: "passed verification again",
		},
		{
			name:  "fails-now",
			impl:  &installedOnly{record: record(true), policies: policies, ok: false},
			calls: []string{fetched, stepVerify}, expect: ErrVerificationFailed,
		},
		{
			name:  "no-policy-applies-now",
			impl:  &installedOnly{record: record(true), policies: policies, ok: false, err: ErrNoPolicyApplies},
			calls: []string{fetched, stepVerify}, expect: ErrNoPolicyApplies,
		},
		{
			name:  "no-policies-published-now",
			impl:  &installedOnly{record: record(true)},
			calls: []string{fetched}, expect: ErrNoPolicyAvailable,
		},
		{
			name:  "kept-results-changed",
			impl:  &installedOnly{record: record(true), policies: policies, err: ErrInstallModified},
			calls: []string{fetched, stepVerify}, expect: ErrInstallModified,
		},
		{
			name:  "verification-breaks",
			impl:  &installedOnly{record: record(true), policies: policies, err: errStep},
			calls: []string{fetched, stepVerify}, expect: errStep,
		},
		{
			// Nothing was kept to verify it on: no policy is even fetched
			name:     "nothing-kept",
			impl:     &installedOnly{record: verifiedRecord(), policies: policies, ok: true},
			verified: notVerified, reason: "no verification results were kept",
		},
		{
			// Installed without verification, it is not held to one now
			name:     "installed-without-verification",
			impl:     &installedOnly{record: record(false), policies: policies, ok: true},
			verified: notVerified, reason: "it was installed without verification",
		},
		{
			name: "verification-disabled",
			impl: &installedOnly{record: record(true), policies: policies, ok: true}, insecure: true,
			verified: notVerified, reason: "verification is disabled",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			listener := &recordingListener{}
			dropper := &Dropper{impl: tc.impl}
			dropper.Options.Listener = listener
			err := dropper.Install(spec, func(o *GetOptions) error {
				o.SkipVerification = tc.insecure
				return nil
			})
			require.Equal(t, tc.calls, tc.impl.calls)
			if tc.expect != nil {
				require.ErrorIs(t, err, tc.expect)
				require.Empty(t, listener.events, "a failure is not reported as nothing to do")
				return
			}
			require.NoError(t, err)
			require.Len(t, listener.events, 1)
			event := listener.events[0]
			require.Equal(t, EventObjectInstall, event.Object)
			require.Equal(t, EventVerbSkipped, event.Verb)
			require.Equal(t, tc.verified, event.GetDataField("verified"))
			require.Contains(t, event.GetDataField("reason"), "drop "+installedVersion+" is already installed")
			require.Contains(t, event.GetDataField("reason"), tc.reason)
		})
	}
}

// An artifact is verified when that is possible: when policies are published
// for it and apply to it. When they are not it is installed without
// verification, and recorded as such. One that policies apply to and fails
// them is refused all the same. Without the option, an artifact there is
// nothing to verify with is refused, as ever.
func TestInstallVerifyWhenPossible(t *testing.T) {
	t.Parallel()
	spec := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName}
	verified, unverified := true, false
	for _, tc := range []struct {
		name     string
		impl     *installSteps
		possible bool
		steps    []string
		recorded *bool
		expect   error
	}{
		{
			name: "policies-apply-and-pass", impl: &installSteps{}, possible: true,
			steps: []string{stepVerify, stepKeep, stepInstall, stepRecord}, recorded: &verified,
		},
		{
			name: "no-policies", impl: &installSteps{noPolicies: true}, possible: true,
			steps: []string{stepInstall, stepRecord}, recorded: &unverified,
		},
		{
			name: "no-policy-applies", impl: &installSteps{verdict: ErrNoPolicyApplies}, possible: true,
			steps: []string{stepVerify, stepInstall, stepRecord}, recorded: &unverified,
		},
		{
			name: "policies-apply-and-fail", impl: &installSteps{verdict: ErrVerificationFailed}, possible: true,
			steps: []string{stepVerify}, expect: ErrVerificationFailed,
		},
		{
			name: "required/no-policies", impl: &installSteps{noPolicies: true},
			steps: nil, expect: ErrNoPolicyAvailable,
		},
		{
			name: "required/no-policy-applies", impl: &installSteps{verdict: ErrNoPolicyApplies},
			steps: []string{stepVerify}, expect: ErrNoPolicyApplies,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dropper := &Dropper{impl: tc.impl}
			err := dropper.Install(spec, WithVerifyWhenPossible(tc.possible))
			require.Equal(t, tc.steps, tc.impl.steps)
			if tc.expect != nil {
				require.ErrorIs(t, err, tc.expect)
				require.Nil(t, tc.impl.recorded, "nothing was installed")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.recorded, tc.impl.recorded)
		})
	}
}

// Asking to verify when possible is asking to verify: it undoes an earlier
// request to skip verification.
func TestWithVerifyWhenPossible(t *testing.T) {
	t.Parallel()
	opts := &GetOptions{}
	require.NoError(t, WithVerifyDownloads(false)(opts))
	require.True(t, opts.SkipVerification)
	require.NoError(t, WithVerifyWhenPossible(true)(opts))
	require.False(t, opts.SkipVerification)
	require.True(t, opts.VerifyWhenPossible)
	require.NoError(t, WithVerifyWhenPossible(false)(opts))
	require.False(t, opts.VerifyWhenPossible)
}

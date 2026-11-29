// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/drop/pkg/inventory"
	"github.com/carabiner-dev/drop/pkg/system"
)

const (
	v100    = "v1.0.0"
	build22 = "build-22"
)

func TestVersionIsNewer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		installed string
		latest    string
		expect    bool
	}{
		{name: "newer-patch", installed: v100, latest: "v1.0.1", expect: true},
		{name: "newer-major", installed: "v1.9.9", latest: "v2.0.0", expect: true},
		{name: "same", installed: v100, latest: v100, expect: false},
		{name: "older", installed: "v2.0.0", latest: v100, expect: false},
		{name: "no-v-prefix", installed: "1.0.0", latest: "v1.1.0", expect: true},
		{name: "prerelease-to-release", installed: "v1.0.0-pre9", latest: v100, expect: true},
		{name: "release-to-prerelease", installed: v100, latest: "v1.0.0-pre9", expect: false},
		{name: "non-semver-differ", installed: build22, latest: "build-23", expect: true},
		{name: "non-semver-same", installed: build22, latest: build22, expect: false},
		{name: "empty-latest", installed: v100, latest: "", expect: false},
		{name: "empty-installed", installed: "", latest: v100, expect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, versionIsNewer(tc.installed, tc.latest))
		})
	}
}

func TestUpdateInstallOptions(t *testing.T) {
	t.Parallel()
	const testToolsDir = "/opt/tools"
	for _, tc := range []struct {
		name             string
		record           *inventory.Record
		expectType       string
		expectBinDir     string
		expectEntry      string
		expectSkipVerify bool
	}{
		{
			name: "verified-binary",
			record: &inventory.Record{
				Kind: string(ArtifactBinary), BinPath: "/opt/tools/cosign", Verified: true,
			},
			expectType: "b", expectBinDir: testToolsDir, expectSkipVerify: false,
		},
		{
			name: "unverified-binary-default-dir",
			record: &inventory.Record{
				Kind: string(ArtifactBinary), Verified: false,
			},
			expectType: "b", expectBinDir: "", expectSkipVerify: true,
		},
		{
			name: "package",
			record: &inventory.Record{
				Kind: string(ArtifactPackage), PackageFormat: system.PackageRPM, Verified: true,
			},
			expectType: "p", expectBinDir: "", expectSkipVerify: false,
		},
		{
			name: "archive-record",
			record: &inventory.Record{
				Kind: string(ArtifactArchive), BinPath: "/opt/tools/gh", ArchiveEntry: "gh_2.0/bin/gh", Verified: true,
			},
			expectType: "a", expectBinDir: testToolsDir, expectEntry: "gh_2.0/bin/gh", expectSkipVerify: false,
		},
		{
			name: "archive-bare-file",
			record: &inventory.Record{
				Kind: string(ArtifactArchive), BinPath: "/opt/tools/gh", Verified: false,
			},
			expectType: "a", expectBinDir: testToolsDir, expectEntry: "", expectSkipVerify: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &GetOptions{}
			for _, fn := range updateInstallOptions(tc.record) {
				require.NoError(t, fn(opts))
			}
			require.True(t, opts.Reinstall, "updates must reinstall over the recorded app")
			require.Equal(t, tc.expectType, opts.DownloadType)
			// filepath.Dir returns OS-native separators on windows
			require.Equal(t, filepath.FromSlash(tc.expectBinDir), opts.BinDir)
			require.Equal(t, tc.expectEntry, opts.ArchiveEntry)
			// An app installed verified is updated verified. One installed
			// without verification is verified when that is possible.
			require.False(t, opts.SkipVerification)
			require.Equal(t, tc.expectSkipVerify, opts.VerifyWhenPossible)
		})
	}
}

func TestSelectInstalled(t *testing.T) {
	t.Parallel()
	inv, _ := removeTestInventory(t)
	dropAppKey := "github.com/carabiner-dev/drop#drop"
	for _, tc := range []struct {
		name    string
		refs    []string
		expect  []string // keys
		mustErr error
		anyErr  bool
	}{
		{name: "no-refs-all", expect: []string{forkedKey, dropAppKey, cosignKey, cosignSBOM}},
		{name: "by-name", refs: []string{testAppName}, expect: []string{dropAppKey}},
		{name: "name-in-two-repos", refs: []string{cosignName}, expect: []string{forkedKey, cosignKey}},
		{name: "name-glob", refs: []string{"cos*"}, expect: []string{forkedKey, cosignKey, cosignSBOM}},
		{name: "name-glob-suffix", refs: []string{"*-sbom"}, expect: []string{cosignSBOM}},
		{name: "question-mark", refs: []string{"dro?"}, expect: []string{dropAppKey}},
		{name: "star", refs: []string{"*"}, expect: []string{forkedKey, dropAppKey, cosignKey, cosignSBOM}},
		{name: "by-repo", refs: []string{cosignRepo}, expect: []string{cosignKey, cosignSBOM}},
		{name: "repo-glob", refs: []string{"sigstore/*"}, expect: []string{cosignKey, cosignSBOM}},
		{name: "host-glob", refs: []string{exampleHost + "/*/*"}, expect: []string{forkedKey}},
		{name: "url", refs: []string{"https://github.com/sigstore/cosign/"}, expect: []string{cosignKey, cosignSBOM}},
		{name: "several-overlapping", refs: []string{"d*", testAppName, "*-sbom"}, expect: []string{dropAppKey, cosignSBOM}},
		{name: "unknown", refs: []string{unknownApp}, mustErr: ErrNotInstalled},
		{name: "glob-no-match", refs: []string{"zz*"}, mustErr: ErrNotInstalled},
		{name: "one-unknown", refs: []string{testAppName, unknownApp}, mustErr: ErrNotInstalled},
		{name: "blank", refs: []string{"  "}, mustErr: ErrNotInstalled},
		{name: "bad-pattern", refs: []string{"co[sign"}, anyErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			keys, err := selectInstalled(inv, tc.refs)
			if tc.mustErr != nil {
				require.ErrorIs(t, err, tc.mustErr)
				return
			}
			if tc.anyErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, keys)
		})
	}
}

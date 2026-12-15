// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestGroupedUsage(t *testing.T) {
	t.Parallel()
	cmd := &cobra.Command{Use: "fake", Run: func(*cobra.Command, []string) {}}
	var binDir string
	cmd.PersistentFlags().StringVar(&binDir, "bin-dir", "/usr/local/bin", "directory to install binaries into")
	defaultAttestOptions().AddFlags(cmd)
	installHelp(cmd)

	usage := cmd.UsageString()

	flags := strings.Index(usage, "Flags:\n")
	attest := strings.Index(usage, "Attestation Flags:\n")
	signing := strings.Index(usage, "Signing Flags:\n")
	require.NotEqual(t, -1, flags)
	require.NotEqual(t, -1, attest)
	require.NotEqual(t, -1, signing)
	require.Less(t, flags, attest, "the command's own flags come first")
	require.Less(t, attest, signing)

	own := usage[flags:attest]
	attestation := usage[attest:signing]
	sign := usage[signing:]
	require.Contains(t, own, "--bin-dir")
	require.NotContains(t, own, "--attest")
	require.Contains(t, attestation, "--attest[=true|false]")
	require.Contains(t, attestation, "--attestation-type")
	require.Contains(t, attestation, "--sign[=true|false]")
	require.NotContains(t, attestation, "--signing-key")
	require.Contains(t, sign, "--signing-key")
	require.Contains(t, sign, "--sigstore-instance")
	require.NotContains(t, sign, "--spiffe-socket", "advanced flags are left out")
	require.NotContains(t, usage, "--sigstore-oidc", "advanced flags are left out")
	require.Contains(t, usage, "more flags not shown")
	require.Contains(t, usage, "--help-all")

	// Leaving the advanced flags out does not hide them for good
	all := helpOf(t, cmd, "--help-all")
	require.Contains(t, all, "--sigstore-oidc-client-id")
	require.Contains(t, all, "--spiffe-socket")
	require.Contains(t, all, "Signing Flags:\n")
	require.NotContains(t, all, "more flags not shown")
}

// helpOf runs the command with the arguments and returns what it printed.
func helpOf(t *testing.T, cmd *cobra.Command, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	require.NoError(t, cmd.Execute())
	return out.String()
}

func TestGroupedUsageWithoutGroups(t *testing.T) {
	t.Parallel()
	cmd := &cobra.Command{Use: "plain", Run: func(*cobra.Command, []string) {}}
	var name string
	cmd.PersistentFlags().StringVar(&name, "name", "", "a name")
	require.Equal(t,
		"Flags:\n"+strings.TrimRight(cmd.LocalFlags().FlagUsages(), "\n"),
		groupedFlagUsages(cmd),
	)

	installHelp(cmd)
	usage := cmd.UsageString()
	require.Contains(t, usage, "\nFlags:\n")
	require.Contains(t, usage, "--name string")
	require.NotContains(t, usage, "more flags not shown")
}

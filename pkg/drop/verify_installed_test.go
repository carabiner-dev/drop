// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	fscollector "github.com/policylabs/collector/repository/filesystem"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	soptions "github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
)

const installedProvenanceType = "https://example.com/drop/provenance/v1"

// publisher is who signs the evidence of a release: a key, and the policy set
// that trusts what it signs.
type publisher struct {
	signing key.PrivateKeyProvider
	policy  *papi.PolicySet
}

func newPublisher(t *testing.T) *publisher {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	signing, err := key.NewParser().ParsePrivateKeyProvider(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	require.NoError(t, err)

	pubPEM, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})))
	require.NoError(t, err)
	set, _, _, err := policy.NewCompiler().Compile([]byte(fmt.Sprintf(`{
		"id": "release",
		"policies": [{
			"id": "provenance",
			"identities": [{"key": {"data": %s}}],
			"tenets": [{
				"id": "built",
				"code": "predicates[0].data.builder == 'ci'",
				"predicates": {"types": [%q]}
			}]
		}]
	}`, pubPEM, installedProvenanceType)))
	require.NoError(t, err)
	require.NotNil(t, set)
	return &publisher{signing: signing, policy: set}
}

// attest writes, in dir, the provenance of an artifact signed by the publisher.
func (p *publisher) attest(t *testing.T, dir, digest string) {
	t.Helper()
	pred, err := structpb.NewStruct(map[string]any{"builder": "ci"})
	require.NoError(t, err)
	stmt, err := protojson.Marshal(&gointoto.Statement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       []*gointoto.ResourceDescriptor{{Name: testBinFile, Digest: map[string]string{algoSHA256: digest}}},
		PredicateType: installedProvenanceType,
		Predicate:     pred,
	})
	require.NoError(t, err)
	env, err := signer.NewSigner().SignStatementToDSSE(stmt, soptions.WithKey(p.signing))
	require.NoError(t, err)
	data, err := protojson.Marshal(env)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "provenance.intoto.json"), data, 0o600))
}

// An installation is verified again from what was kept with it: the evidence
// comes from the results kept when it was installed, not from the release,
// and the policies from the caller. What the policies trust decides.
func TestVerifyInstalled(t *testing.T) {
	t.Parallel()
	artifact := []byte("the artifact")
	sum := sha256.Sum256(artifact)
	digest := hex.EncodeToString(sum[:])

	// The release: an artifact and its provenance, signed by its publisher
	released := t.TempDir()
	trusted := newPublisher(t)
	trusted.attest(t, released, digest)
	downloaded := filepath.Join(t.TempDir(), testBinFile)
	require.NoError(t, os.WriteFile(downloaded, artifact, 0o600))

	asset := &github.Asset{
		Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile,
		Os: "linux", Arch: "amd64",
	}
	opts := &Options{Listener: &NoopListener{}}

	// Verify it as an installation does, with the release's attestations
	clctr, err := fscollector.New(fscollector.WithFS(os.DirFS(released)))
	require.NoError(t, err)
	subject, err := assetSubject(asset, downloaded)
	require.NoError(t, err)
	ok, first, err := verifySubject(opts, []*papi.PolicySet{trusted.policy}, asset, subject, clctr)
	require.NoError(t, err)
	require.True(t, ok, first)

	// ... and record the installation, keeping the results
	dir := t.TempDir()
	invPath := filepath.Join(dir, "installed.json")
	di := &defaultImplementation{inventoryPath: invPath}
	install := &InstallArtifact{Kind: ArtifactBinary, Asset: asset, InstallName: testAppName}
	kept, err := di.KeepVerification(&GetOptions{}, install, first)
	require.NoError(t, err)
	require.NoError(t, di.RecordInstall(&GetOptions{BinDir: t.TempDir()}, install, downloaded, kept))
	recorded := func() *inventory.Record {
		t.Helper()
		inv, err := inventory.OpenFile(invPath)
		require.NoError(t, err)
		record := inv.Get("github.com/carabiner-dev/drop#drop")
		require.NotNil(t, record)
		return record
	}
	record := recorded()
	require.Equal(t, "linux", record.OS)
	require.Equal(t, "amd64", record.Arch)

	// The release is gone: what is verified again is what was kept
	require.NoError(t, os.RemoveAll(released))

	t.Run("passes-with-the-publisher-policy", func(t *testing.T) {
		t.Parallel()
		ok, again, err := di.VerifyInstalled(opts, []*papi.PolicySet{trusted.policy}, recorded())
		require.NoError(t, err)
		require.True(t, ok, again)
		require.Equal(t, digest, again.GetSubject().GetDigest()[algoSHA256])
		require.Equal(t, first.GetSubject().GetDigest(), again.GetSubject().GetDigest())
	})

	// The evidence kept is not trusted for being kept: a policy that trusts
	// another signer does not accept it.
	t.Run("fails-with-a-policy-that-trusts-another-signer", func(t *testing.T) {
		t.Parallel()
		ok, _, err := di.VerifyInstalled(opts, []*papi.PolicySet{newPublisher(t).policy}, recorded())
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("nothing-kept", func(t *testing.T) {
		t.Parallel()
		none := recorded()
		none.Verification = nil
		_, _, err := di.VerifyInstalled(opts, []*papi.PolicySet{trusted.policy}, none)
		require.ErrorContains(t, err, "no verification results kept")
	})

	t.Run("results-about-another-artifact", func(t *testing.T) {
		t.Parallel()
		other := recorded()
		other.Digest = map[string]string{algoSHA256: "00"}
		_, _, err := di.VerifyInstalled(opts, []*papi.PolicySet{trusted.policy}, other)
		require.ErrorIs(t, err, ErrInstallModified)
		require.ErrorContains(t, err, "about another artifact")
	})
}

// Results that are not the ones that were kept are refused before anything
// in them is read.
func TestVerifyInstalledResultsChanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	invPath := filepath.Join(dir, "installed.json")
	di := &defaultImplementation{inventoryPath: invPath}
	asset := &github.Asset{Host: installedHost, Org: testOrg, Repo: testAppName, Version: testVersion, Name: testBinFile}
	install := &InstallArtifact{Kind: ArtifactBinary, Asset: asset, InstallName: testAppName}
	downloaded := filepath.Join(t.TempDir(), testBinFile)
	require.NoError(t, os.WriteFile(downloaded, []byte("the artifact"), 0o600))
	require.NoError(t, di.RecordInstall(&GetOptions{BinDir: t.TempDir()}, install, downloaded, keepResults(t, di, install)))

	inv, err := inventory.OpenFile(invPath)
	require.NoError(t, err)
	record := inv.Get("github.com/carabiner-dev/drop#drop")
	require.NotNil(t, record)
	path := filepath.Join(dir, filepath.FromSlash(record.Verification.Path))
	opts := &Options{Listener: &NoopListener{}}

	data, err := os.ReadFile(path) //nolint:gosec // a file the test just had written
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append(data, '\n'), 0o600)) //nolint:gosec // a file of the test's own
	_, _, err = di.VerifyInstalled(opts, []*papi.PolicySet{{}}, record)
	require.ErrorIs(t, err, ErrInstallModified)
	require.ErrorContains(t, err, "not the ones that were kept")

	require.NoError(t, os.Remove(path))
	_, _, err = di.VerifyInstalled(opts, []*papi.PolicySet{{}}, record)
	require.ErrorIs(t, err, ErrInstallModified)
	require.ErrorContains(t, err, "missing")
}

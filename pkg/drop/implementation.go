// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package drop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/carabiner-dev/hasher"
	"github.com/go-git/go-billy/v5/helper/iofs"
	intoto "github.com/in-toto/attestation/go/v1"
	acontext "github.com/policylabs/ampel/pkg/context"
	"github.com/policylabs/ampel/pkg/evidence"
	"github.com/policylabs/ampel/pkg/verifier"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
	fscollector "github.com/policylabs/collector/repository/filesystem"
	gitcollector "github.com/policylabs/collector/repository/git"
	"github.com/policylabs/collector/repository/release"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/repository/results"
	"github.com/policylabs/predicates"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
	util "sigs.k8s.io/release-utils/helpers"
	"sigs.k8s.io/release-utils/http"

	"github.com/carabiner-dev/drop/pkg/github"
	"github.com/carabiner-dev/drop/pkg/inventory"
	"github.com/carabiner-dev/drop/pkg/system"
)

type installerImplementation interface {
	// GetSystemInfo reads the required data from the system to let the installer
	// choose the proper artifacts and how and where to install binaries and packages.
	GetSystemInfo(*Options) (*system.Info, error)

	// Choose asset takes an asset specifier and chooses the proper file to download
	// and install in the system.
	ChooseAsset(*GetOptions, *github.Client, github.AssetDataProvider) (github.AssetDataProvider, error)

	// SelectInstallArtifact decides which release artifact (binary or system
	// package) will be installed on the local system.
	SelectInstallArtifact(*GetOptions, *github.Client, *system.Info, github.AssetDataProvider) (*InstallArtifact, error)

	// Fetch policies uses a provider to look for policies in a structured data source.
	FetchPolicies(*Options, github.AssetDataProvider) ([]*papi.PolicySet, error)

	// Download asset gets a file from a github release and makes it available in a directory
	DownloadAssetToTmp(*GetOptions, github.AssetDataProvider) (string, error)

	// DownloadAssetToWriter gets an asset from a release to an already opened file
	DownloadAssetToWriter(*GetOptions, io.Writer, github.AssetDataProvider) error

	// DownloadAssetToWriter gets an asset from a release to an already opened file
	DownloadAssetToFile(*GetOptions, github.AssetDataProvider) (string, error)

	// VerifyAsset verifies that a file complioes with a set of policies
	VerifyAsset(*Options, []*papi.PolicySet, github.AssetDataProvider, string) (bool, *papi.ResultSet, error)

	// VerifyInstalled verifies again, with a set of policies, the artifact
	// of an installation, on the evidence kept with its record.
	VerifyInstalled(*Options, []*papi.PolicySet, *inventory.Record) (bool, *papi.ResultSet, error)

	// AttestResults writes an attestation of a verification of the named
	// app's asset and returns the path of the file.
	AttestResults(*GetOptions, string, github.AssetDataProvider, *papi.ResultSet) (string, error)

	// InstallAsset invokes the system mechanism to set up the downloaded artifact
	// in the local machine.
	InstallAsset(*GetOptions, *system.Info, *InstallArtifact, string) error

	// RecordInstall registers a successful installation in the user's
	// inventory database so it can later be verified, updated or removed.
	RecordInstall(*GetOptions, *InstallArtifact, string, *KeptVerification) error

	// KeepVerification stores the results of the verification an artifact
	// passed, before the artifact is installed. They are not part of the
	// installation's record until RecordInstall puts them there.
	KeepVerification(*GetOptions, *InstallArtifact, *papi.ResultSet) (*KeptVerification, error)

	// RemoveInstalled removes the artifact a previous installation left in
	// the system: a binary file or a package (through the package manager).
	RemoveInstalled(*GetOptions, *inventory.Record) error

	// ForgetInstall deletes an app's record from the inventory.
	ForgetInstall(*GetOptions, *inventory.Record) error
}

type defaultImplementation struct {
	runner commandRunner

	// inventoryPath overrides the location of the inventory database,
	// when empty the default (in the user's config dir) is used.
	inventoryPath string

	// policyRepository overrides how the default policy repository of an
	// organization is located (tests point it at local repositories).
	// When nil, DefaultPolicyRepository is used.
	policyRepository func(host, org string) string
}

func (di *defaultImplementation) GetSystemInfo(*Options) (*system.Info, error) {
	return system.GetInfo()
}

// findInstallable looks in a list of release assets for the installable (or
// plain asset) matching the spec name, defaulting to the repository name.
// findInstallable returns the installable (or plain asset) a spec points to.
// The spec name, defaulting to the repository name, is matched first. When
// the spec carries no name and nothing in the release is named after the
// repository, the fallback is the only installable shipping a variant for
// the platform (releases often name binaries differently than the repo).
// Several such installables are an error listing them, so the user can pick
// one with the #name syntax. Nothing matching returns nil without error.
func findInstallable(assets []github.AssetDataProvider, spec github.AssetDataProvider, osName, arch string) (github.AssetDataProvider, error) {
	name := specName(spec)
	for _, asset := range assets {
		if asset.GetName() == name {
			return asset, nil
		}
	}

	// An explicit name is never second-guessed
	if spec.GetName() != "" {
		return nil, nil
	}

	candidates := []string{}
	var found github.AssetDataProvider
	for _, asset := range assets {
		inst, ok := asset.(*github.Installable)
		if !ok || !hasVariant(inst, osName, arch) {
			continue
		}
		candidates = append(candidates, inst.GetName())
		found = inst
	}
	switch len(candidates) {
	case 0:
		return nil, nil
	case 1:
		logrus.Debugf("no asset named %q, using the only installable for %s/%s: %s", name, osName, arch, candidates[0])
		return found, nil
	default:
		return nil, fmt.Errorf(
			"%w for %s/%s (%s): pick one with %s/%s/%s#<name>", ErrAmbiguousInstallable,
			osName, arch, strings.Join(candidates, ", "), spec.GetHost(), spec.GetOrg(), spec.GetRepo(),
		)
	}
}

// hasVariant reports if an installable ships a variant for a platform.
func hasVariant(inst *github.Installable, osName, arch string) bool {
	for _, v := range inst.Variants {
		if v.Os == osName && v.Arch == arch {
			return true
		}
	}
	return false
}

// ChooseAsset selects an installable matching the spec name and local platform
func (di *defaultImplementation) ChooseAsset(opts *GetOptions, client *github.Client, spec github.AssetDataProvider) (github.AssetDataProvider, error) {
	assets, err := client.ListReleaseInstallables(spec)
	if err != nil {
		return nil, fmt.Errorf("fetching release assets: %w", err)
	}

	asset, err := findInstallable(assets, spec, opts.OS, opts.Arch)
	if err != nil {
		return nil, err
	}
	if asset != nil {
		// Found. Now check if it has variants for the local OS
		if installable, ok := asset.(*github.Installable); ok {
			var wantedVariant github.AssetDataProvider
			var binaryVariant *github.Asset
			sysPackageFormat := system.GetPreferredPackage(system.GetSystemOSFamily())

			for _, variant := range installable.Variants {
				// If the os or arch is not what we want, ignore it.
				if variant.Os != opts.OS || variant.Arch != opts.Arch {
					continue
				}

				// Signatures, SBOMs and other metadata files published
				// along the artifacts are never chosen automatically.
				if isMetadataFile(variant.GetName()) {
					continue
				}

				// Check to see if its a package or archive
				packageType := system.PackageExtensions.GetTypeFromFile(variant.GetName())
				archiveType := system.ArchiveExtensions.GetTypeFromFile(variant.GetName())

				// If we want a binary and this is a package or archive, ignore
				if opts.DownloadType != "" && opts.DownloadType == "b" && (archiveType != "" || packageType != "") {
					continue
				}

				// If we want a package and this is not one, ignore
				if opts.DownloadType != "" && opts.DownloadType == "p" && packageType == "" {
					continue
				}

				// Same for archive, skip if it is something else
				if opts.DownloadType != "" && opts.DownloadType == "a" && archiveType == "" {
					continue
				}

				// Binaries win over packages and archives, but keep
				// looking in case the release ships several flavors for
				// the platform: the canonical one (shortest name) wins.
				if packageType == "" && archiveType == "" {
					if binaryVariant == nil || len(variant.GetName()) < len(binaryVariant.GetName()) {
						binaryVariant = variant
					}
					continue
				}

				// If we are looking for a package, check if the asset matches
				// the system format:
				if opts.DownloadType == "p" && packageType == sysPackageFormat {
					opts.computedFilename = variant.GetName()
					return variant, nil
				}

				// Otherwise capture the asset but prefer archives
				if wantedVariant == nil {
					wantedVariant = variant
				} else if archiveType != "" {
					wantedVariant = variant
				}
			}

			// Binaries are downloaded under the installable name
			if binaryVariant != nil {
				opts.computedFilename = installable.GetName()
				if binaryVariant.Os == system.OSWindows {
					opts.computedFilename += ".exe"
				}
				return binaryVariant, nil
			}

			if wantedVariant != nil {
				opts.computedFilename = wantedVariant.GetName()
				return wantedVariant, nil
			}

			logrus.Debugf("no variant found for %s/%s", opts.OS, opts.Arch)
			return nil, ErrNoPlatformVariant
		}

		// If the file matches, it is not an installable, return the plain asset
		opts.computedFilename = asset.GetName()
		return asset, nil
	}

	// Before we go, now check all variants for a matching filename in case
	// the user specified the exact name in the URL spec:
	name := specName(spec)
	for _, asset := range assets {
		installable, ok := asset.(*github.Installable)
		if !ok {
			continue
		}
		for _, v := range installable.Variants {
			if v.GetName() == name {
				opts.computedFilename = v.GetName()
				return v, nil
			}
		}
	}

	return nil, fmt.Errorf("no asset found for %s", spec.GetRepo())
}

// FetchPolicies reads the policies that apply to an artifact: those its
// organization publishes (or the ones in the configured policy repository)
// and, when there are none, the community maintained ones.
func (di *defaultImplementation) FetchPolicies(opts *Options, asset github.AssetDataProvider) ([]*papi.PolicySet, error) {
	locate := di.policyRepository
	if locate == nil {
		locate = DefaultPolicyRepository
	}
	repoBaseUrl := locate(asset.GetHost(), asset.GetOrg())
	if opts.PolicyRepository != "" {
		repoBaseUrl = opts.PolicyRepository
	}

	// Policies are read from two directories of the policy repository:
	// the organization-wide one, applying to every release, and the
	// repository's own.
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectPolicy, Verb: EventVerbGet,
			Data: map[string]string{"repo": repoBaseUrl, dataKeyPath: PolicyPathsLabel(asset.GetRepo())},
		},
	)
	sets, err := fetchPolicySets(repoBaseUrl, PolicyPaths(asset.GetRepo()))
	if err != nil {
		return nil, err
	}
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectPolicy, Verb: EventVerbDone,
			Data: map[string]string{"count": fmt.Sprintf("%d", len(sets))},
		},
	)

	// Projects without policies of their own fall back to the community
	// repository, unless the policy source was set explicitly.
	if len(sets) > 0 || opts.PolicyRepository != "" || opts.CommunityPolicyRepository == "" {
		return sets, nil
	}

	communityPath := CommunityPolicyPath(asset.GetOrg(), asset.GetRepo())
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectPolicy, Verb: EventVerbGet,
			Data: map[string]string{
				"repo": opts.CommunityPolicyRepository, dataKeyPath: communityPath + "/",
				EventDataCommunity: strconv.FormatBool(true),
			},
		},
	)
	sets, err = fetchPolicySets(opts.CommunityPolicyRepository, []string{communityPath})
	if err != nil {
		return nil, err
	}
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectPolicy, Verb: EventVerbDone,
			Data: map[string]string{"count": fmt.Sprintf("%d", len(sets)), EventDataCommunity: strconv.FormatBool(true)},
		},
	)
	return sets, nil
}

// fetchPolicySets reads the policy set attestations found in the given
// directories of a git repository, all from a single shallow clone. A
// missing repository or directory yields no policy sets, not an error.
func fetchPolicySets(repoBaseUrl string, dirs []string) ([]*papi.PolicySet, error) {
	// Create the git repository for the collector agent
	arepo, err := gitcollector.New(
		gitcollector.WithLocator(fmt.Sprintf("%s#%s", repoBaseUrl, dirs[0])),
	)
	if err != nil {
		return nil, fmt.Errorf("creating git collector: %w", err)
	}

	ret := []*papi.PolicySet{}
	for i, dir := range dirs {
		if i > 0 {
			if err := setCollectorPath(arepo, dir); err != nil {
				return nil, err
			}
		}
		logrus.Debugf("Fetching policies from %s#%s", repoBaseUrl, dir)

		// Create the attestation fetcher. Agents cache what they fetch
		// by predicate type, so each directory gets its own agent over
		// the shared clone.
		agent, err := collector.New(
			collector.WithRepository(arepo),
		)
		if err != nil {
			return nil, fmt.Errorf("creating collector agent: %w", err)
		}

		// Fetch all policy set attestations, published under the current
		// predicate type or the legacy one.
		attestations, err := agent.FetchAttestationsByPredicateType(
			context.Background(), []attestation.PredicateType{
				predicates.PredicateTypePolicySet, predicates.PredicateTypePolicySet0,
			},
		)
		// If there were errors fetching attestations, there are two special
		// cases we want to handle as non-errors:
		if err != nil {
			// 1. The policy repository does not exist (this error also
			// returns if the repository requires auth). Nothing else to read.
			if strings.Contains(strings.ToLower(err.Error()), "repository not found") {
				logrus.Debugf("policy repository %s does not exist", repoBaseUrl)
				return []*papi.PolicySet{}, nil
			}

			// 2. The policy repo exists, but this directory does not.
			if strings.Contains(err.Error(), "file does not exist") {
				logrus.Debugf("policy repository has no policies in %s", dir)
				continue
			}

			// Otherwise it is a true error
			return nil, fmt.Errorf("fetching policies from %s: %w", dir, err)
		}
		sets, err := compilePolicySets(attestations)
		if err != nil {
			return nil, err
		}
		ret = append(ret, sets...)
	}
	return ret, nil
}

// setCollectorPath points an already cloned git collector at another
// directory of the same checkout, so several policy directories are read
// from a single clone.
func setCollectorPath(c *gitcollector.Collector, dir string) error {
	if c.Repo == nil {
		return errors.New("policy repository is not cloned")
	}
	wt, err := c.Repo.Worktree()
	if err != nil {
		return fmt.Errorf("reading policy repository worktree: %w", err)
	}
	fsc, err := fscollector.New(
		fscollector.WithFS(iofs.New(wt.Filesystem)),
		fscollector.WithPath(dir),
	)
	if err != nil {
		return fmt.Errorf("creating filesystem collector: %w", err)
	}
	c.FSCollector = fsc
	return nil
}

// compilePolicySets parses the policy sets carried by policy attestations and
// compiles them, resolving the policies they reference from other locations
// (such as the community policies repository) so they reach the verifier with
// their tenets in place. A reference that cannot be resolved is an error:
// silently dropping it would verify against fewer policies than the
// publisher intended.
func compilePolicySets(attestations []attestation.Envelope) ([]*papi.PolicySet, error) {
	ret := []*papi.PolicySet{}
	parser := policy.NewParser()
	compiler := policy.NewCompiler()
	for _, att := range attestations {
		// Since these attestations were already parsed, these two
		// should never happen, but we still want to avoid panics:
		if att.GetStatement() == nil {
			logrus.Error("policy attestation has no statement")
			continue
		}
		if att.GetStatement().GetPredicate() == nil {
			logrus.Error("policy attestation has no predicate")
			continue
		}
		pset, err := parser.ParsePolicySet(att.GetStatement().GetPredicate().GetData())
		if err != nil {
			logrus.Errorf("parsing policy set: %v", err)
			continue
		}
		compiled, err := compiler.CompileSet(pset)
		if err != nil {
			return nil, fmt.Errorf("compiling policy set %q: %w", pset.GetId(), err)
		}
		ret = append(ret, compiled)
	}
	return ret, nil
}

// DownloadAssetToTmp fetches the asset to a temporary directory, keeping its
// filename (package managers require local files to have proper extensions).
func (di *defaultImplementation) DownloadAssetToTmp(opts *GetOptions, asset github.AssetDataProvider) (string, error) {
	dir, err := os.MkdirTemp("", "drop-install-")
	if err != nil {
		return "", fmt.Errorf("creating temporary directory: %w", err)
	}

	filename := opts.computedFilename
	if filename == "" {
		filename = asset.GetName()
	}

	// Send the event to the notifier
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectAsset, Verb: EventVerbGet,
			Data: map[string]string{"filename": filename, "size": fmt.Sprintf("%d", asset.GetSize())},
		},
	)

	filePath := filepath.Join(dir, filename)
	tmpfile, err := os.Create(filePath) //nolint:gosec
	if err != nil {
		_ = os.RemoveAll(dir) //nolint:errcheck
		return "", fmt.Errorf("creating temporary file: %w", err)
	}
	defer tmpfile.Close() //nolint:errcheck

	// Get the data
	if err := di.DownloadAssetToWriter(opts, tmpfile, asset); err != nil {
		_ = os.RemoveAll(dir) //nolint:errcheck
		return "", err
	}
	return filePath, nil
}

// assetSubject hashes the downloaded file into the subject descriptor of the
// verification. The descriptor names the release asset and points at its
// download URL rather than at the local copy, so the identity carried into
// policies and attestations is the published artifact, not a temporary file.
func assetSubject(asset github.AssetDataProvider, filePath string) (*intoto.ResourceDescriptor, error) {
	res, err := hasher.New().HashFiles([]string{filePath})
	if err != nil {
		return nil, fmt.Errorf("hashing file: %w", err)
	}
	if len(*res) != 1 {
		return nil, fmt.Errorf("expected one set of hashes from file, got %d", len(*res))
	}
	subject := res.ToResourceDescriptors()[0]
	if url := asset.GetDownloadURL(); url != "" {
		subject.Uri = url
	}
	if name := asset.GetName(); name != "" {
		subject.Name = name
	}
	return subject, nil
}

// finalizeResultSet fills in the set level fields the verifier leaves empty
// when evaluating a list of policy sets: the subject, the evaluation dates
// and the status. The status follows drop's own verdict (any result other
// than PASS fails the verification) so attestations built from the set
// never contradict what drop did. When a single policy set was evaluated
// it is referenced the way the verifier does when running one.
func finalizeResultSet(
	rs *papi.ResultSet, subject *intoto.ResourceDescriptor, policies []*papi.PolicySet,
	start *timestamppb.Timestamp, passed bool,
) {
	rs.Subject = subject
	rs.Status = papi.StatusFAIL
	if passed {
		rs.Status = papi.StatusPASS
	}
	if rs.GetDateStart() == nil {
		rs.DateStart = start
	}
	if rs.GetDateEnd() == nil {
		rs.DateEnd = timestamppb.Now()
	}
	if len(policies) == 1 && rs.GetPolicySet() == nil {
		rs.PolicySet = &papi.PolicyRef{
			Id:      policies[0].GetId(),
			Version: policies[0].GetMeta().GetVersion(),
		}
		rs.Meta = policies[0].GetMeta()
	}
}

// policyResultMessage returns the human message explaining a policy's result:
// the assessment of a passing tenet when the policy passed, the error of a
// failing tenet when it did not, falling back to the policy description or id
// when the tenets carry no message.
func policyResultMessage(r *papi.Result) string {
	passed := r.GetStatus() == papi.StatusPASS
	for _, eval := range r.GetEvalResults() {
		switch {
		case eval.GetStatus() == papi.StatusSKIP && eval.GetAssessment().GetMessage() != "":
			// A skipped policy explains itself through its condition
			return eval.GetAssessment().GetMessage()
		case passed && eval.GetStatus() == papi.StatusPASS && eval.GetAssessment().GetMessage() != "":
			return eval.GetAssessment().GetMessage()
		case !passed && eval.GetStatus() != papi.StatusPASS && eval.GetError().GetMessage() != "":
			return eval.GetError().GetMessage()
		}
	}
	if desc := r.GetMeta().GetDescription(); desc != "" {
		return desc
	}
	return r.GetPolicy().GetId()
}

// Context values drop exposes to policies about the artifact under
// verification. Policies declare the ones they use in their context block.
const (
	ContextHost       = "drop_host"       // GitHub host, e.g. github.com
	ContextOrg        = "drop_org"        // repository owner
	ContextRepo       = "drop_repo"       // repository name
	ContextRepository = "drop_repository" // repository URL
	ContextTag        = "drop_tag"        // release tag as published, e.g. v1.2.3
	ContextVersion    = "drop_version"    // release tag without the leading v, e.g. 1.2.3
	ContextAsset      = "drop_asset"      // name of the release asset being verified
	ContextOS         = "drop_os"         // operating system of the asset, when known
	ContextArch       = "drop_arch"       // architecture of the asset, when known
)

// releaseContext returns the context provider exposing the artifact's
// release coordinates to policies, so they can branch on the version being
// installed (for example with the semver plugin) or on its platform.
func releaseContext(asset github.AssetDataProvider) acontext.MapAnyProvider {
	values := acontext.MapAnyProvider{
		ContextHost:       asset.GetHost(),
		ContextOrg:        asset.GetOrg(),
		ContextRepo:       asset.GetRepo(),
		ContextRepository: asset.GetRepoURL(),
		ContextTag:        asset.GetVersion(),
		ContextVersion:    strings.TrimPrefix(asset.GetVersion(), "v"),
		ContextAsset:      asset.GetName(),
	}
	if a, ok := asset.(*github.Asset); ok {
		values[ContextOS] = a.Os
		values[ContextArch] = a.Arch
	}
	return values
}

func (di *defaultImplementation) VerifyAsset(
	opts *Options, policies []*papi.PolicySet, asset github.AssetDataProvider, filePath string,
) (bool, *papi.ResultSet, error) {
	// For now we only support attestations published along the artifact
	// (as GitHub assets):
	clctr, err := release.New(
		release.WithRepo(asset.GetRepoURL()),
		release.WithTag(asset.GetVersion()),
	)
	if err != nil {
		return false, nil, fmt.Errorf("unable to create release attestation collector")
	}

	// Generate the subject resource descriptor from the file
	subject, err := assetSubject(asset, filePath)
	if err != nil {
		return false, nil, err
	}
	return verifySubject(opts, policies, asset, subject, clctr)
}

// VerifyInstalled verifies again the artifact of an installation, with the
// policies handed to it, on the evidence kept with the installation's
// record instead of the one published with the release.
//
// The policies are not kept with the installation: they are what says who
// is trusted to have signed the evidence, and come from where the caller
// reads them every time. What is kept is the evidence, which is verified
// against them as it was when the artifact was installed, and the subject
// that was verified: the artifact, by its digests.
func (di *defaultImplementation) VerifyInstalled(
	opts *Options, policies []*papi.PolicySet, record *inventory.Record,
) (bool, *papi.ResultSet, error) {
	inv, err := di.openInventory()
	if err != nil {
		return false, nil, err
	}
	kept := verificationPath(inv, record)
	if kept == "" {
		return false, nil, fmt.Errorf("%s %s has no verification results kept", record.Name, record.Version)
	}

	// The results have to be the ones that were kept, about the artifact
	// that was installed.
	if expected := record.Verification.Digest[algorithmSHA256]; expected != "" {
		actual, err := fileDigest(kept)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil, fmt.Errorf(
					"the verification results of %s %s are missing: %w", record.Name, record.Version, ErrInstallModified,
				)
			}
			return false, nil, fmt.Errorf("checking verification results: %w", err)
		}
		if actual != expected {
			return false, nil, fmt.Errorf(
				"the verification results of %s %s are not the ones that were kept: %w",
				record.Name, record.Version, ErrInstallModified,
			)
		}
	}
	subject, err := keptSubject(kept)
	if err != nil {
		return false, nil, fmt.Errorf("reading verification results: %w", err)
	}
	if recorded := record.Digest[algorithmSHA256]; recorded != "" && subject.GetDigest()[algorithmSHA256] != recorded {
		return false, nil, fmt.Errorf(
			"the verification results of %s %s are about another artifact: %w",
			record.Name, record.Version, ErrInstallModified,
		)
	}

	clctr, err := results.New(results.WithPath(kept))
	if err != nil {
		return false, nil, fmt.Errorf("reading the evidence kept with the installation: %w", err)
	}
	return verifySubject(opts, policies, recordAsset(record), subject, clctr)
}

// recordAsset returns the release asset an installation's record is about.
func recordAsset(record *inventory.Record) *github.Asset {
	return &github.Asset{
		Host: record.Host, Org: record.Org, Repo: record.Repo,
		Version: record.Version, Name: record.Asset,
		Os: record.OS, Arch: record.Arch,
	}
}

// keptSubject reads the subject of the verification results kept with an
// installation: the artifact that was verified.
func keptSubject(file string) (*intoto.ResourceDescriptor, error) {
	envs, err := envelope.Parsers.ParseFiles([]string{file})
	if err != nil {
		return nil, err
	}
	if len(envs) != 1 || envs[0].GetPredicate() == nil {
		return nil, errors.New("not a results attestation")
	}
	set := &papi.ResultSet{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(envs[0].GetPredicate().GetData(), set); err != nil {
		return nil, fmt.Errorf("parsing results: %w", err)
	}
	if len(set.GetSubject().GetDigest()) == 0 {
		return nil, errors.New("results name no subject")
	}
	return set.GetSubject(), nil
}

// verifySubject verifies a subject with a set of policies, reading the
// evidence from a collector, and tells the listener how it goes.
func verifySubject(
	opts *Options, policies []*papi.PolicySet, asset github.AssetDataProvider,
	subject *intoto.ResourceDescriptor, clctr attestation.Repository,
) (bool, *papi.ResultSet, error) {
	opts.Listener.HandleEvent(
		&Event{Object: EventObjectVerification, Verb: EventVerbRunning},
	)

	// Create the new ampel verifier
	vrfr, err := verifier.New(verifier.WithCollector(clctr))
	if err != nil {
		return false, nil, fmt.Errorf("creating new AMPEL verifier: %w", err)
	}

	// Run the artifact verification, one policy set at a time. Verifying a
	// set (rather than its policies) is what applies the set's common
	// context values and signer identities to every policy in it. The
	// artifact passes when every set passes.
	start := timestamppb.Now()
	resultSet := &papi.ResultSet{}
	statuses := make([]string, 0, len(policies))

	// Policies get the release coordinates as context values. The results
	// carry the evidence they are reached on, so that they are enough to
	// verify the asset again later (see keepVerification).
	vopts := verifier.NewVerificationOptions()
	vopts.EmbedEvidence = true
	releaseValues := releaseContext(asset)
	vopts.WithContextProvider(&releaseValues)

	for _, set := range policies {
		rs, err := vrfr.VerifySubjectWithPolicySet(
			context.Background(), &vopts, set, subject,
		)
		if err != nil {
			return false, nil, fmt.Errorf("error running artifact verification (policy set %q): %w", set.GetId(), err)
		}
		statuses = append(statuses, rs.GetStatus())
		if len(policies) == 1 {
			resultSet = rs
			break
		}
		resultSet.Results = append(resultSet.Results, rs.GetResults()...)
	}
	passed, applied := verificationOutcome(statuses)
	finalizeResultSet(resultSet, subject, policies, start, passed)

	// The sets are verified one by one, which leaves the content of each
	// attestation in every reference to it: keep it once.
	evidence.Record(resultSet, true)

	// Report every policy's outcome with the message its tenets produced
	for _, r := range resultSet.GetResults() {
		opts.Listener.HandleEvent(
			&Event{
				Object: EventObjectVerification, Verb: EventVerbResult,
				Data: map[string]string{
					EventDataPolicy:  r.GetPolicy().GetId(),
					EventDataStatus:  r.GetStatus(),
					EventDataMessage: policyResultMessage(r),
				},
			},
		)
	}

	p := "true"
	if !passed {
		p = "false"
	}

	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectVerification, Verb: EventVerbDone,
			Data: map[string]string{
				"passed":         p,
				EventDataResults: strconv.Itoa(len(resultSet.GetResults())),
			},
		},
	)

	// Policies that all skipped verified nothing: that is not a pass.
	if !applied {
		return false, resultSet, ErrNoPolicyApplies
	}
	return passed, resultSet, nil
}

// verificationOutcome derives the artifact's verdict from the status of the
// policy sets evaluated against it. Any failing set fails the artifact.
// Skipped sets (whose policies did not apply to this release) never count
// against it, but when every set skipped nothing was verified, reported
// through applied=false.
func verificationOutcome(statuses []string) (passed, applied bool) {
	skipped := 0
	for _, status := range statuses {
		switch status {
		case papi.StatusFAIL:
			return false, true
		case papi.StatusSKIP:
			skipped++
		}
	}
	if len(statuses) > 0 && skipped == len(statuses) {
		return false, false
	}
	return true, true
}

// DownloadAssetToWriter downloads the asset data to the supplied writer
func (di *defaultImplementation) DownloadAssetToWriter(opts *GetOptions, w io.Writer, asset github.AssetDataProvider) error {
	if asset.GetDownloadURL() == "" {
		return fmt.Errorf("asset has nor download URL defined")
	}
	agent := http.NewAgent().WithTimeout(time.Duration(opts.TransferTimeOut) * time.Second)
	if err := agent.GetToWriter(w, asset.GetDownloadURL()); err != nil {
		return fmt.Errorf("fetching data: %w", err)
	}
	return nil
}

// DownloadAssetToFile downloads an asset to a file. The filename will be determined
// by the installable name, type and arch.
func (di *defaultImplementation) DownloadAssetToFile(opts *GetOptions, asset github.AssetDataProvider) (string, error) {
	filename := opts.computedFilename
	if opts.FileName != "" {
		// TODO(puerco): Check if this is a dir.
		//  and if so, use the computed filename and
		if util.IsDir(opts.FileName) {
			filename = path.Join(filename, opts.computedFilename)
		} else {
			filename = opts.FileName
		}
	}

	// Send the event to the notifier
	opts.Listener.HandleEvent(
		&Event{
			Object: EventObjectAsset, Verb: EventVerbGet,
			Data: map[string]string{"filename": filename, "size": fmt.Sprintf("%d", asset.GetSize())},
		},
	)

	p := filepath.Join(opts.DownloadPath, filename)
	if util.Exists(p) {
		return "", fmt.Errorf("file %q already exists, will not overwrite", p)
	}
	f, err := os.Create(p) //nolint:gosec
	if err != nil {
		return "", fmt.Errorf("downloading file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	if err := di.DownloadAssetToWriter(opts, f, asset); err != nil {
		return "", err
	}

	return p, nil
}

// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	ggcrtypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/internal/cli"
	"chainguard.dev/apko/pkg/build"
	"chainguard.dev/apko/pkg/build/oci"
	"chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/sbom/generator/spdx"
)

const (
	spdxMediaType     = "application/spdx+json"
	emptyConfigDigest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
)

var referrersModes = []struct {
	name         string
	referrersAPI bool
}{
	{name: "referrers API", referrersAPI: true},
	{name: "referrers tag fallback", referrersAPI: false},
}

// newSentinelRegistry serves h, or an in-memory registry when h is nil, and
// rejects any request lacking the header set by the returned remote options.
// It returns the host of the registry.
func newSentinelRegistry(t *testing.T, h http.Handler, opts ...registry.Option) (string, []remote.Option) {
	t.Helper()

	if h == nil {
		h = registry.New(opts...)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Magic") != "SecretValue" {
			http.Error(w, "missing magic header", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(s.Close)

	u, err := url.Parse(s.URL)
	require.NoError(t, err)

	return u.Host, []remote.Option{remote.WithTransport(&sentinel{s.Client().Transport})}
}

func publishWithSBOMs(t *testing.T, ropt []remote.Option, archs []string, sbomPath string, attach bool, tags ...string) error {
	t.Helper()

	opts := []build.Option{
		build.WithConfig(filepath.Join("testdata", "apko.yaml"), []string{}),
		build.WithTags(tags...),
		build.WithSBOMGenerators(spdx.New()),
	}
	publishOpts := []cli.PublishOption{cli.WithTags(tags...), cli.WithAttachSBOM(attach)}

	return cli.PublishCmd(t.Context(), "", types.ParseArchitectures(archs), ropt, sbomPath, withIsolatedDirs(t, opts...), publishOpts)
}

func readSBOMReferrers(t *testing.T, sbomPath string) []oci.SBOMReferrer {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(sbomPath, "sbom-referrers.json"))
	require.NoError(t, err)

	var referrers []oci.SBOMReferrer
	require.NoError(t, json.Unmarshal(b, &referrers))
	return referrers
}

func referrersOf(t *testing.T, repo name.Repository, digest v1.Hash, ropt []remote.Option) []v1.Descriptor {
	t.Helper()

	idx, err := remote.Referrers(repo.Digest(digest.String()), ropt...)
	require.NoError(t, err)
	im, err := idx.IndexManifest()
	require.NoError(t, err)
	return im.Manifests
}

func fallbackTag(repo name.Repository, digest v1.Hash) name.Tag {
	return repo.Tag(strings.Replace(digest.String(), ":", "-", 1))
}

func requireNotFound(t *testing.T, err error) {
	t.Helper()

	var terr *transport.Error
	require.ErrorAs(t, err, &terr)
	require.Equal(t, http.StatusNotFound, terr.StatusCode)
}

func fallbackTagExists(t *testing.T, repo name.Repository, digest v1.Hash, ropt []remote.Option) bool {
	t.Helper()

	_, err := remote.Head(fallbackTag(repo, digest), ropt...)
	if err == nil {
		return true
	}
	requireNotFound(t, err)
	return false
}

// requireSBOMReferrers checks that every image of the index tagged as dst
// has exactly one well-formed SBOM referrer matching the files in sbomPath,
// and that the index itself has none. It returns the image digests.
func requireSBOMReferrers(t *testing.T, dst, sbomPath string, wantArchs int, referrersAPI bool, ropt []remote.Option) []v1.Hash {
	t.Helper()

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	repo := ref.Context()

	idx, err := remote.Index(ref, ropt...)
	require.NoError(t, err)
	im, err := idx.IndexManifest()
	require.NoError(t, err)
	require.Len(t, im.Manifests, wantArchs)

	byArch := map[string]oci.SBOMReferrer{}
	for _, r := range readSBOMReferrers(t, sbomPath) {
		if r.Repository == repo.String() {
			byArch[r.Arch] = r
		}
	}
	require.Len(t, byArch, wantArchs)

	digests := make([]v1.Hash, 0, len(im.Manifests))
	for _, m := range im.Manifests {
		digests = append(digests, m.Digest)
		arch := types.ParseArchitecture(m.Platform.Architecture).ToAPK()
		sbomFile := fmt.Sprintf("sbom-%s.spdx.json", arch)

		descs := referrersOf(t, repo, m.Digest, ropt)
		require.Len(t, descs, 1, "referrers of %s image", arch)
		desc := descs[0]
		require.Equal(t, ggcrtypes.OCIManifestSchema1, desc.MediaType)
		require.Equal(t, referrersAPI, !fallbackTagExists(t, repo, m.Digest, ropt))
		if !referrersAPI {
			require.Equal(t, spdxMediaType, desc.ArtifactType)
		}

		img, err := remote.Image(repo.Digest(desc.Digest.String()), ropt...)
		require.NoError(t, err)
		mf, err := img.Manifest()
		require.NoError(t, err)

		require.Equal(t, spdxMediaType, mf.ArtifactType)
		require.Equal(t, ggcrtypes.OCIManifestSchema1, mf.MediaType)
		require.Equal(t, v1.Descriptor{
			MediaType: ggcrtypes.OCIEmptyJSON,
			Size:      2,
			Digest:    v1.Hash{Algorithm: "sha256", Hex: strings.TrimPrefix(emptyConfigDigest, "sha256:")},
		}, mf.Config)
		rawConfig, err := img.RawConfigFile()
		require.NoError(t, err)
		require.Equal(t, "{}", string(rawConfig))

		require.Equal(t, &v1.Descriptor{
			MediaType: m.MediaType,
			Size:      m.Size,
			Digest:    m.Digest,
		}, mf.Subject)

		child, err := idx.Image(m.Digest)
		require.NoError(t, err)
		cf, err := child.ConfigFile()
		require.NoError(t, err)
		require.Equal(t, map[string]string{
			"org.opencontainers.image.created": cf.Created.UTC().Format("2006-01-02T15:04:05Z07:00"),
		}, mf.Annotations)

		want, err := os.ReadFile(filepath.Join(sbomPath, sbomFile))
		require.NoError(t, err)
		wantDigest, wantSize, err := v1.SHA256(bytes.NewReader(want))
		require.NoError(t, err)
		require.Equal(t, []v1.Descriptor{{
			MediaType:   spdxMediaType,
			Size:        wantSize,
			Digest:      wantDigest,
			Annotations: map[string]string{"org.opencontainers.image.title": sbomFile},
		}}, mf.Layers)

		layers, err := img.Layers()
		require.NoError(t, err)
		require.Len(t, layers, 1)
		rc, err := layers[0].Compressed()
		require.NoError(t, err)
		got, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.Equal(t, string(want), string(got))

		require.Equal(t, oci.SBOMReferrer{
			Repository:         repo.String(),
			Arch:               arch,
			SubjectDigest:      m.Digest.String(),
			SBOMDigest:         wantDigest.String(),
			SBOMManifestDigest: desc.Digest.String(),
			MediaType:          spdxMediaType,
		}, byArch[arch])
	}

	indexDigest, err := idx.Digest()
	require.NoError(t, err)
	require.Empty(t, referrersOf(t, repo, indexDigest, ropt))
	require.False(t, fallbackTagExists(t, repo, indexDigest, ropt))

	return digests
}

func TestPublishAttachSBOM(t *testing.T) {
	for _, tc := range referrersModes {
		t.Run(tc.name, func(t *testing.T) {
			unsetSourceDateEpoch(t)

			host, ropt := newSentinelRegistry(t, nil, registry.WithReferrersSupport(tc.referrersAPI))
			dst := host + "/test/publish"
			archs := []string{"amd64", "arm64"}

			sbomPath := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, archs, sbomPath, true, dst))
			requireSBOMReferrers(t, dst, sbomPath, 2, tc.referrersAPI, ropt)

			again := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, archs, again, true, dst))
			requireSBOMReferrers(t, dst, again, 2, tc.referrersAPI, ropt)
			require.Equal(t, readSBOMReferrers(t, sbomPath), readSBOMReferrers(t, again))
		})
	}
}

func TestPublishAttachSBOMSingleArch(t *testing.T) {
	for _, tc := range referrersModes {
		t.Run(tc.name, func(t *testing.T) {
			unsetSourceDateEpoch(t)

			host, ropt := newSentinelRegistry(t, nil, registry.WithReferrersSupport(tc.referrersAPI))
			dst := host + "/test/publish"

			sbomPath := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, []string{"arm64"}, sbomPath, true, dst))
			requireSBOMReferrers(t, dst, sbomPath, 1, tc.referrersAPI, ropt)
			require.Equal(t, "aarch64", readSBOMReferrers(t, sbomPath)[0].Arch)
		})
	}
}

func TestPublishAttachSBOMSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")

	host, ropt := newSentinelRegistry(t, nil)
	dst := host + "/test/publish"
	archs := []string{"amd64", "arm64"}

	sbomPath := t.TempDir()
	require.NoError(t, publishWithSBOMs(t, ropt, archs, sbomPath, true, dst))
	digests := requireSBOMReferrers(t, dst, sbomPath, 2, false, ropt)

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	for _, d := range digests {
		desc := referrersOf(t, ref.Context(), d, ropt)[0]
		require.Equal(t, "2023-11-14T22:13:20Z", desc.Annotations["org.opencontainers.image.created"])
	}

	again := t.TempDir()
	require.NoError(t, publishWithSBOMs(t, ropt, archs, again, true, dst))
	require.Equal(t, readSBOMReferrers(t, sbomPath), readSBOMReferrers(t, again))
}

func TestPublishAttachSBOMRepairsFallbackTag(t *testing.T) {
	unsetSourceDateEpoch(t)

	host, ropt := newSentinelRegistry(t, nil)
	dst := host + "/test/publish"
	archs := []string{"amd64", "arm64"}

	sbomPath := t.TempDir()
	require.NoError(t, publishWithSBOMs(t, ropt, archs, sbomPath, true, dst))
	digests := requireSBOMReferrers(t, dst, sbomPath, 2, false, ropt)

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	repo := ref.Context()
	for _, d := range digests {
		require.NoError(t, remote.Delete(fallbackTag(repo, d), ropt...))
		require.Empty(t, referrersOf(t, repo, d, ropt))
	}

	again := t.TempDir()
	require.NoError(t, publishWithSBOMs(t, ropt, archs, again, true, dst))
	requireSBOMReferrers(t, dst, again, 2, false, ropt)
	require.Equal(t, readSBOMReferrers(t, sbomPath), readSBOMReferrers(t, again))
}

func TestPublishAttachSBOMMultipleRepositories(t *testing.T) {
	for _, tc := range referrersModes {
		t.Run(tc.name, func(t *testing.T) {
			unsetSourceDateEpoch(t)

			r := registry.New(registry.WithReferrersSupport(tc.referrersAPI))
			var mu sync.Mutex
			stored := map[string]bool{}
			var referrers, orphans []string
			host, ropt := newSentinelRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				repo, _, isManifest := strings.Cut(strings.TrimPrefix(req.URL.Path, "/v2/"), "/manifests/")
				if req.Method != http.MethodPut || !isManifest {
					r.ServeHTTP(w, req)
					return
				}
				body, err := io.ReadAll(req.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				req.Body = io.NopCloser(bytes.NewReader(body))

				var mf v1.Manifest
				digest, _, err := v1.SHA256(bytes.NewReader(body))
				if err != nil || json.Unmarshal(body, &mf) != nil {
					http.Error(w, "invalid manifest", http.StatusBadRequest)
					return
				}
				mu.Lock()
				if mf.Subject != nil {
					referrers = append(referrers, repo)
					if !stored[repo+"@"+mf.Subject.Digest.String()] {
						orphans = append(orphans, repo+"@"+mf.Subject.Digest.String())
					}
				}
				mu.Unlock()

				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				if rec.Code == http.StatusCreated {
					mu.Lock()
					stored[repo+"@"+digest.String()] = true
					mu.Unlock()
				}
				for k, v := range rec.Header() {
					w.Header()[k] = v
				}
				w.WriteHeader(rec.Code)
				w.Write(rec.Body.Bytes())
			}))
			tags := []string{
				host + "/test/one:latest",
				host + "/test/one:v1",
				host + "/test/two:latest",
			}

			sbomPath := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, []string{"amd64", "arm64"}, sbomPath, true, tags...))
			for _, tag := range tags {
				requireSBOMReferrers(t, tag, sbomPath, 2, tc.referrersAPI, ropt)
			}
			require.Len(t, readSBOMReferrers(t, sbomPath), 4)

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, []string{"test/one", "test/one", "test/two", "test/two"}, referrers)
			require.Empty(t, orphans, "referrers pushed before their subjects")
		})
	}
}

func TestPublishAttachSBOMKeepsExistingReferrer(t *testing.T) {
	for _, tc := range referrersModes {
		t.Run(tc.name, func(t *testing.T) {
			unsetSourceDateEpoch(t)

			host, ropt := newSentinelRegistry(t, nil, registry.WithReferrersSupport(tc.referrersAPI))
			dst := host + "/test/publish"
			other := host + "/test/other"
			archs := []string{"amd64", "arm64"}

			first := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, archs, first, true, dst))
			requireSBOMReferrers(t, dst, first, 2, tc.referrersAPI, ropt)
			attached := readSBOMReferrers(t, first)

			second := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, archs, second, true, other, dst))

			ref, err := name.ParseReference(dst)
			require.NoError(t, err)
			otherRef, err := name.ParseReference(other)
			require.NoError(t, err)

			var kept, fresh []oci.SBOMReferrer
			for _, r := range readSBOMReferrers(t, second) {
				switch r.Repository {
				case ref.Context().String():
					kept = append(kept, r)
				case otherRef.Context().String():
					fresh = append(fresh, r)
				}
			}
			require.Equal(t, attached, kept)
			require.Len(t, fresh, 2)

			for i, r := range fresh {
				require.Equal(t, attached[i].SubjectDigest, r.SubjectDigest)
				require.NotEqual(t, attached[i].SBOMDigest, r.SBOMDigest)
				require.NotEqual(t, attached[i].SBOMManifestDigest, r.SBOMManifestDigest)

				sbom, err := os.ReadFile(filepath.Join(second, fmt.Sprintf("sbom-%s.spdx.json", r.Arch)))
				require.NoError(t, err)
				sbomDigest, _, err := v1.SHA256(bytes.NewReader(sbom))
				require.NoError(t, err)
				require.Equal(t, sbomDigest.String(), r.SBOMDigest)
			}

			for _, r := range attached {
				subject, err := v1.NewHash(r.SubjectDigest)
				require.NoError(t, err)
				descs := referrersOf(t, ref.Context(), subject, ropt)
				require.Len(t, descs, 1)
				require.Equal(t, r.SBOMManifestDigest, descs[0].Digest.String())
			}
			requireSBOMReferrers(t, other, second, 2, tc.referrersAPI, ropt)
		})
	}
}

func TestPublishAttachSBOMFailureLeavesTagUnpublished(t *testing.T) {
	unsetSourceDateEpoch(t)

	r := registry.New()
	host, ropt := newSentinelRegistry(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/manifests/") {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if bytes.Contains(body, []byte(`"artifactType"`)) {
				http.Error(w, "artifacts are not accepted", http.StatusBadRequest)
				return
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		r.ServeHTTP(w, req)
	}))
	dst := host + "/test/publish"

	sbomPath := t.TempDir()
	err := publishWithSBOMs(t, ropt, []string{"amd64", "arm64"}, sbomPath, true, dst)
	require.ErrorContains(t, err, "attaching sboms: failed to publish sbom referrer for")

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	_, err = remote.Head(ref, ropt...)
	requireNotFound(t, err)
	require.NoFileExists(t, filepath.Join(sbomPath, "sbom-referrers.json"))
}

func TestPublishInvalidSBOMPathFailsBeforePush(t *testing.T) {
	unsetSourceDateEpoch(t)

	host, ropt := newSentinelRegistry(t, nil)
	dst := host + "/test/publish"

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	err := publishWithSBOMs(t, ropt, []string{"amd64", "arm64"}, filepath.Join(file, "sboms"), true, dst)
	require.ErrorContains(t, err, "creating sbom path")

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	repos, err := remote.Catalog(t.Context(), ref.Context().Registry, ropt...)
	require.NoError(t, err)
	require.Empty(t, repos)
	_, err = remote.Head(ref, ropt...)
	requireNotFound(t, err)
}

func TestPublishCreatesSBOMPath(t *testing.T) {
	unsetSourceDateEpoch(t)

	host, ropt := newSentinelRegistry(t, nil)
	dst := host + "/test/publish"

	sbomPath := filepath.Join(t.TempDir(), "nested", "sboms")
	require.NoError(t, publishWithSBOMs(t, ropt, []string{"amd64", "arm64"}, sbomPath, true, dst))
	requireSBOMReferrers(t, dst, sbomPath, 2, false, ropt)
}

func TestPublishWithoutAttachSBOM(t *testing.T) {
	for _, tc := range referrersModes {
		t.Run(tc.name, func(t *testing.T) {
			unsetSourceDateEpoch(t)

			host, ropt := newSentinelRegistry(t, nil, registry.WithReferrersSupport(tc.referrersAPI))
			dst := host + "/test/publish"

			sbomPath := t.TempDir()
			require.NoError(t, publishWithSBOMs(t, ropt, []string{"amd64", "arm64"}, sbomPath, false, dst))

			ref, err := name.ParseReference(dst)
			require.NoError(t, err)
			repo := ref.Context()

			idx, err := remote.Index(ref, ropt...)
			require.NoError(t, err)
			im, err := idx.IndexManifest()
			require.NoError(t, err)
			require.Len(t, im.Manifests, 2)

			indexDigest, err := idx.Digest()
			require.NoError(t, err)
			digests := []v1.Hash{indexDigest}
			for _, m := range im.Manifests {
				digests = append(digests, m.Digest)
			}
			for _, d := range digests {
				require.Empty(t, referrersOf(t, repo, d, ropt))
				require.False(t, fallbackTagExists(t, repo, d, ropt))
			}

			require.NoFileExists(t, filepath.Join(sbomPath, "sbom-referrers.json"))
			require.FileExists(t, filepath.Join(sbomPath, "sbom-x86_64.spdx.json"))
		})
	}
}

func TestPublishAttachSBOMRequiresSPDX(t *testing.T) {
	unsetSourceDateEpoch(t)

	host, ropt := newSentinelRegistry(t, nil)
	dst := host + "/test/publish"
	opts := []build.Option{
		build.WithConfig(filepath.Join("testdata", "apko.yaml"), []string{}),
		build.WithTags(dst),
	}
	publishOpts := []cli.PublishOption{cli.WithTags(dst), cli.WithAttachSBOM(true)}
	archs := types.ParseArchitectures([]string{"amd64", "arm64"})

	err := cli.PublishCmd(t.Context(), "", archs, ropt, "", withIsolatedDirs(t, opts...), publishOpts)
	require.ErrorContains(t, err, "no spdx SBOM found for image")

	ref, err := name.ParseReference(dst)
	require.NoError(t, err)
	_, err = remote.Head(ref, ropt...)
	requireNotFound(t, err)
}

func TestPublishAttachSBOMLocalFailsBeforeBuild(t *testing.T) {
	opts := []build.Option{build.WithConfig(filepath.Join(t.TempDir(), "missing.yaml"), []string{})}
	publishOpts := []cli.PublishOption{
		cli.WithTags("registry.invalid/test/publish"),
		cli.WithLocal(true),
		cli.WithAttachSBOM(true),
	}

	sbomPath := filepath.Join(t.TempDir(), "sboms")
	err := cli.PublishCmd(t.Context(), "", nil, nil, sbomPath, withIsolatedDirs(t, opts...), publishOpts)
	require.EqualError(t, err, "--attach-sbom cannot be used with --local")
	require.NoDirExists(t, sbomPath)
}

func TestPublishAttachSBOMFlagValidation(t *testing.T) {
	config := filepath.Join("testdata", "apko.yaml")

	defaultTransport, defaultLogger := http.DefaultTransport, slog.Default()
	t.Cleanup(func() {
		http.DefaultTransport = defaultTransport
		slog.SetDefault(defaultLogger)
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "sbom generation disabled",
			args: []string{"--attach-sbom", "--sbom=false"},
			want: "--attach-sbom requires SBOM generation, but --sbom=false was set",
		},
		{
			name: "no spdx format",
			args: []string{"--attach-sbom", "--sbom-formats=cyclonedx"},
			want: `--attach-sbom requires the spdx SBOM format, but --sbom-formats is "cyclonedx"`,
		},
		{
			name: "no formats",
			args: []string{"--attach-sbom", "--sbom-formats="},
			want: `--attach-sbom requires the spdx SBOM format, but --sbom-formats is ""`,
		},
		{
			name: "local",
			args: []string{"--attach-sbom", "--local"},
			want: "--attach-sbom cannot be used with --local",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cli.New()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"publish", config, "registry.invalid/test/publish:latest"}, tc.args...))

			err := cmd.ExecuteContext(t.Context())
			require.EqualError(t, err, tc.want)
		})
	}
}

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

package oci

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	ggcrtypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"

	"chainguard.dev/apko/pkg/build/types"
)

// sbomTestIndex returns an index of one image per architecture, created at
// the given time, and an SPDX SBOM file for each of them plus one for the
// index and one in another format.
func sbomTestIndex(t *testing.T, created time.Time, archs ...string) (v1.ImageIndex, []types.SBOM) {
	t.Helper()

	dir := t.TempDir()
	var idx v1.ImageIndex = empty.Index
	var sboms []types.SBOM
	for _, a := range archs {
		arch := types.ParseArchitecture(a)

		img, err := random.Image(64, 1)
		require.NoError(t, err)
		img, err = mutate.CreatedAt(img, v1.Time{Time: created})
		require.NoError(t, err)
		digest, err := img.Digest()
		require.NoError(t, err)
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{
			Add:        img,
			Descriptor: v1.Descriptor{Platform: arch.ToOCIPlatform()},
		})

		other := filepath.Join(dir, fmt.Sprintf("sbom-%s.other.json", arch.ToAPK()))
		require.NoError(t, os.WriteFile(other, []byte("other"), 0o600))
		sboms = append(sboms, types.SBOM{Arch: arch.String(), Path: other, Format: "other", Digest: digest})

		path := filepath.Join(dir, fmt.Sprintf("sbom-%s.spdx.json", arch.ToAPK()))
		require.NoError(t, os.WriteFile(path, []byte(`{"spdxVersion":"SPDX-2.3","name":"`+a+`"}`), 0o600))
		sboms = append(sboms, types.SBOM{Arch: arch.String(), Path: path, Format: "spdx", Digest: digest})
	}

	indexDigest, err := idx.Digest()
	require.NoError(t, err)
	indexSBOM := filepath.Join(dir, "sbom-index.spdx.json")
	require.NoError(t, os.WriteFile(indexSBOM, []byte(`{"name":"index"}`), 0o600))
	sboms = append(sboms, types.SBOM{Path: indexSBOM, Format: "spdx", Digest: indexDigest})

	return idx, sboms
}

func TestBuildSBOMReferrers(t *testing.T) {
	created := time.Date(2023, time.November, 14, 22, 13, 20, 0, time.FixedZone("", 3600))
	idx, sboms := sbomTestIndex(t, created, "arm64", "amd64")

	referrers, err := BuildSBOMReferrers(idx, sboms)
	require.NoError(t, err)
	require.Len(t, referrers, 2)
	require.Equal(t, "aarch64", referrers[0].Arch)
	require.Equal(t, "x86_64", referrers[1].Arch)

	im, err := idx.IndexManifest()
	require.NoError(t, err)
	subjects := map[string]v1.Descriptor{}
	for _, m := range im.Manifests {
		subjects[types.ParseArchitecture(m.Platform.Architecture).ToAPK()] = m
	}

	for _, r := range referrers {
		subject := subjects[r.Arch]
		sbomFile := fmt.Sprintf("sbom-%s.spdx.json", r.Arch)
		var content []byte
		for _, s := range sboms {
			if filepath.Base(s.Path) == sbomFile {
				content, err = os.ReadFile(s.Path)
				require.NoError(t, err)
			}
		}
		contentDigest, contentSize, err := v1.SHA256(bytes.NewReader(content))
		require.NoError(t, err)

		raw, err := r.image.RawManifest()
		require.NoError(t, err)
		var mf v1.Manifest
		require.NoError(t, json.Unmarshal(raw, &mf))
		require.Equal(t, v1.Manifest{
			SchemaVersion: 2,
			MediaType:     ggcrtypes.OCIManifestSchema1,
			ArtifactType:  "application/spdx+json",
			Config: v1.Descriptor{
				MediaType: ggcrtypes.OCIEmptyJSON,
				Size:      2,
				Digest:    v1.Hash{Algorithm: "sha256", Hex: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
			},
			Layers: []v1.Descriptor{{
				MediaType:   "application/spdx+json",
				Size:        contentSize,
				Digest:      contentDigest,
				Annotations: map[string]string{"org.opencontainers.image.title": sbomFile},
			}},
			Annotations: map[string]string{"org.opencontainers.image.created": "2023-11-14T21:13:20Z"},
			Subject: &v1.Descriptor{
				MediaType: subject.MediaType,
				Size:      subject.Size,
				Digest:    subject.Digest,
			},
		}, mf)

		manifestDigest, _, err := v1.SHA256(bytes.NewReader(raw))
		require.NoError(t, err)
		require.Equal(t, subject.Digest.String(), r.SubjectDigest)
		require.Equal(t, contentDigest.String(), r.SBOMDigest)
		require.Equal(t, manifestDigest.String(), r.SBOMManifestDigest)
		require.Equal(t, "application/spdx+json", r.MediaType)

		rawConfig, err := r.image.RawConfigFile()
		require.NoError(t, err)
		require.Equal(t, "{}", string(rawConfig))
		layers, err := r.image.Layers()
		require.NoError(t, err)
		require.Len(t, layers, 1)
	}

	again, err := BuildSBOMReferrers(idx, sboms)
	require.NoError(t, err)
	for i := range referrers {
		require.Equal(t, referrers[i].SBOMManifestDigest, again[i].SBOMManifestDigest)
	}

	b, err := json.Marshal(referrers[0])
	require.NoError(t, err)
	require.JSONEq(t, fmt.Sprintf(
		`{"arch":"aarch64","subject_digest":%q,"sbom_digest":%q,"sbom_manifest_digest":%q,"media_type":"application/spdx+json"}`,
		referrers[0].SubjectDigest, referrers[0].SBOMDigest, referrers[0].SBOMManifestDigest,
	), string(b))
}

func TestBuildSBOMReferrersMissingSBOM(t *testing.T) {
	idx, sboms := sbomTestIndex(t, time.Unix(0, 0), "amd64", "arm64")

	var withoutArm64 []types.SBOM
	for _, s := range sboms {
		if s.Format == "spdx" && s.Arch == "arm64" {
			continue
		}
		withoutArm64 = append(withoutArm64, s)
	}

	_, err := BuildSBOMReferrers(idx, withoutArm64)
	require.ErrorContains(t, err, "no spdx SBOM found for image sha256:")

	_, err = BuildSBOMReferrers(idx, nil)
	require.ErrorContains(t, err, "no spdx SBOM found for image sha256:")
}

func TestBuildSBOMReferrersUnreadableSBOM(t *testing.T) {
	idx, sboms := sbomTestIndex(t, time.Unix(0, 0), "amd64")
	for _, s := range sboms {
		require.NoError(t, os.Remove(s.Path))
	}

	_, err := BuildSBOMReferrers(idx, sboms)
	require.ErrorContains(t, err, "reading sbom")
}

func TestPublishSBOMReferrersNotBuilt(t *testing.T) {
	repo, err := name.NewRepository("registry.invalid/test/publish")
	require.NoError(t, err)

	_, err = PublishSBOMReferrers(t.Context(), repo, []SBOMReferrer{{
		Arch:               "x86_64",
		SubjectDigest:      "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
		SBOMManifestDigest: "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
	}})
	require.EqualError(t, err, "sbom referrer for x86_64 was not built by BuildSBOMReferrers")
}

// sbomTestRegistry serves an in-memory registry without the referrers API.
// respond is called with the ordinal of each request to the referrers API
// and returns the status to answer it with: 0 leaves the request to the
// registry and 200 answers with an empty list of referrers.
func sbomTestRegistry(t *testing.T, respond func(n int) int) name.Repository {
	t.Helper()

	r := registry.New()
	var mu sync.Mutex
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if respond != nil && strings.Contains(req.URL.Path, "/referrers/") {
			mu.Lock()
			n++
			status := respond(n)
			mu.Unlock()
			switch status {
			case 0:
			case http.StatusOK:
				w.Header().Set("Content-Type", string(ggcrtypes.OCIImageIndex))
				fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":%q,"manifests":[]}`, ggcrtypes.OCIImageIndex)
				return
			default:
				http.Error(w, "referrers are unavailable", status)
				return
			}
		}
		r.ServeHTTP(w, req)
	}))
	t.Cleanup(s.Close)

	u, err := url.Parse(s.URL)
	require.NoError(t, err)
	repo, err := name.NewRepository(u.Host + "/test/publish")
	require.NoError(t, err)
	return repo
}

func TestPublishSBOMReferrers(t *testing.T) {
	idx, sboms := sbomTestIndex(t, time.Unix(0, 0), "amd64", "arm64")
	built, err := BuildSBOMReferrers(idx, sboms)
	require.NoError(t, err)

	repo := sbomTestRegistry(t, nil)
	require.NoError(t, remote.WriteIndex(repo.Tag("latest"), idx))

	attached, err := PublishSBOMReferrers(t.Context(), repo, built)
	require.NoError(t, err)
	require.Len(t, attached, 2)
	for i, r := range attached {
		want := built[i]
		want.Repository = repo.String()
		want.image = nil
		require.Equal(t, want, r)

		subject, err := name.NewDigest(repo.String() + "@" + r.SubjectDigest)
		require.NoError(t, err)
		descs, err := listReferrers(subject)
		require.NoError(t, err)
		require.Len(t, descs, 1)
		require.Equal(t, r.SBOMManifestDigest, descs[0].Digest.String())
	}

	again, err := PublishSBOMReferrers(t.Context(), repo, built)
	require.NoError(t, err)
	require.Equal(t, attached, again)
}

func TestPublishSBOMReferrersKeepsExisting(t *testing.T) {
	idx, sboms := sbomTestIndex(t, time.Unix(0, 0), "amd64", "arm64")
	first, err := BuildSBOMReferrers(idx, sboms)
	require.NoError(t, err)

	repo := sbomTestRegistry(t, nil)
	require.NoError(t, remote.WriteIndex(repo.Tag("latest"), idx))
	attached, err := PublishSBOMReferrers(t.Context(), repo, first)
	require.NoError(t, err)

	for _, s := range sboms {
		require.NoError(t, os.WriteFile(s.Path, []byte(`{"spdxVersion":"SPDX-2.3","name":"changed-`+s.Arch+`"}`), 0o600))
	}
	second, err := BuildSBOMReferrers(idx, sboms)
	require.NoError(t, err)
	for i := range first {
		require.Equal(t, first[i].SubjectDigest, second[i].SubjectDigest)
		require.NotEqual(t, first[i].SBOMDigest, second[i].SBOMDigest)
		require.NotEqual(t, first[i].SBOMManifestDigest, second[i].SBOMManifestDigest)
	}

	kept, err := PublishSBOMReferrers(t.Context(), repo, second)
	require.NoError(t, err)
	require.Equal(t, attached, kept)

	for _, r := range kept {
		subject, err := name.NewDigest(repo.String() + "@" + r.SubjectDigest)
		require.NoError(t, err)
		descs, err := listReferrers(subject)
		require.NoError(t, err)
		require.Len(t, descs, 1)
		require.Equal(t, r.SBOMManifestDigest, descs[0].Digest.String())
	}
	for _, r := range second {
		_, err := remote.Head(repo.Digest(r.SBOMManifestDigest))
		var terr *transport.Error
		require.ErrorAs(t, err, &terr)
		require.Equal(t, http.StatusNotFound, terr.StatusCode)
	}
}

func TestPublishSBOMReferrersErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		respond    func(n int) int
		want       string
		wantPushed bool
	}{
		{
			name: "listing before the push fails",
			respond: func(n int) int {
				if n == 1 {
					return http.StatusForbidden
				}
				return 0
			},
			want: "listing referrers of ",
		},
		{
			name: "registering the referrer fails",
			respond: func(n int) int {
				if n == 2 {
					return http.StatusForbidden
				}
				return 0
			},
			want:       "failed to publish sbom referrer for aarch64",
			wantPushed: true,
		},
		{
			name: "listing after the push fails",
			respond: func(n int) int {
				if n == 3 {
					return http.StatusForbidden
				}
				return 0
			},
			want:       "listing referrers of ",
			wantPushed: true,
		},
		{
			name:       "not listed after registering again",
			respond:    func(int) int { return http.StatusOK },
			want:       "is not listed as a referrer of ",
			wantPushed: true,
		},
		{
			name: "listing after registering again fails",
			respond: func(n int) int {
				if n == 5 {
					return http.StatusForbidden
				}
				return http.StatusOK
			},
			want:       "listing referrers of ",
			wantPushed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx, sboms := sbomTestIndex(t, time.Unix(0, 0), "amd64", "arm64")
			built, err := BuildSBOMReferrers(idx, sboms)
			require.NoError(t, err)

			repo := sbomTestRegistry(t, tc.respond)
			require.NoError(t, remote.WriteIndex(repo.Tag("latest"), idx))

			_, err = PublishSBOMReferrers(t.Context(), repo, built)
			require.ErrorContains(t, err, tc.want)

			_, err = remote.Head(repo.Digest(built[0].SBOMManifestDigest))
			if tc.wantPushed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			_, err = remote.Head(repo.Digest(built[1].SBOMManifestDigest))
			require.Error(t, err)
		})
	}
}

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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	ggcrtypes "github.com/google/go-containerregistry/pkg/v1/types"
	"go.opentelemetry.io/otel"

	"github.com/chainguard-dev/clog"

	"chainguard.dev/apko/pkg/build/types"
)

// SPDXJSONMediaType is the media type of an SPDX SBOM serialized as JSON.
const SPDXJSONMediaType ggcrtypes.MediaType = "application/spdx+json"

const (
	spdxFormat        = "spdx"
	createdAnnotation = "org.opencontainers.image.created"
	titleAnnotation   = "org.opencontainers.image.title"
)

var emptyConfig = []byte("{}")

// SBOMReferrer describes an SBOM attached to a single-architecture image as
// an OCI referrer artifact.
type SBOMReferrer struct {
	Repository         string `json:"repository,omitempty"`
	Arch               string `json:"arch"`
	SubjectDigest      string `json:"subject_digest"`
	SBOMDigest         string `json:"sbom_digest"`
	SBOMManifestDigest string `json:"sbom_manifest_digest"`
	MediaType          string `json:"media_type"`

	image v1.Image
}

// BuildSBOMReferrers builds one OCI referrer artifact per image in idx from
// the SPDX SBOM generated for that image. The index itself gets no referrer.
func BuildSBOMReferrers(idx v1.ImageIndex, sboms []types.SBOM) ([]SBOMReferrer, error) {
	manifest, err := idx.IndexManifest()
	if err != nil {
		return nil, fmt.Errorf("failed to get index manifest: %w", err)
	}

	referrers := make([]SBOMReferrer, 0, len(manifest.Manifests))
	for _, m := range manifest.Manifests {
		sbom, ok := spdxSBOMForImage(sboms, m.Digest)
		if !ok {
			return nil, fmt.Errorf("no %s SBOM found for image %s", spdxFormat, m.Digest)
		}

		img, err := idx.Image(m.Digest)
		if err != nil {
			return nil, fmt.Errorf("failed to get image %s from index: %w", m.Digest, err)
		}
		subject, err := subjectDescriptor(img)
		if err != nil {
			return nil, fmt.Errorf("describing image %s: %w", m.Digest, err)
		}
		cf, err := img.ConfigFile()
		if err != nil {
			return nil, fmt.Errorf("reading config of image %s: %w", m.Digest, err)
		}

		content, err := os.ReadFile(sbom.Path)
		if err != nil {
			return nil, fmt.Errorf("reading sbom: %w", err)
		}

		referrer, err := newSBOMReferrer(content, filepath.Base(sbom.Path), subject, cf.Created.Time)
		if err != nil {
			return nil, fmt.Errorf("building sbom referrer for image %s: %w", m.Digest, err)
		}
		referrer.Arch = types.ParseArchitecture(sbom.Arch).ToAPK()
		referrers = append(referrers, referrer)
	}

	sort.Slice(referrers, func(i, j int) bool {
		return referrers[i].Arch < referrers[j].Arch
	})

	return referrers, nil
}

// PublishSBOMReferrers attaches referrer artifacts built by BuildSBOMReferrers
// to their subjects in repo, which must hold those subjects. A subject that
// already has an SPDX SBOM referrer keeps it and gets no other one. It
// returns the referrers attached to the subjects in repo.
func PublishSBOMReferrers(ctx context.Context, repo name.Repository, referrers []SBOMReferrer, remoteOpts ...remote.Option) ([]SBOMReferrer, error) {
	log := clog.FromContext(ctx)
	_, span := otel.Tracer("apko").Start(ctx, "PublishSBOMReferrers")
	defer span.End()

	attached := make([]SBOMReferrer, 0, len(referrers))
	for _, r := range referrers {
		img := r.image
		if img == nil {
			return nil, fmt.Errorf("sbom referrer for %s was not built by BuildSBOMReferrers", r.Arch)
		}
		digest, err := img.Digest()
		if err != nil {
			return nil, fmt.Errorf("computing digest of sbom referrer for %s: %w", r.Arch, err)
		}
		ref := repo.Digest(digest.String())
		subject := repo.Digest(r.SubjectDigest)

		r.Repository = repo.String()
		r.SBOMManifestDigest = digest.String()
		r.image = nil

		descs, err := listReferrers(subject, remoteOpts...)
		if err != nil {
			return nil, fmt.Errorf("listing referrers of %s: %w", subject, err)
		}
		existing, err := findSBOMReferrer(repo, descs, digest, remoteOpts...)
		if err != nil {
			return nil, fmt.Errorf("inspecting referrers of %s: %w", subject, err)
		}
		if existing != nil {
			if existing.SBOMManifestDigest == r.SBOMManifestDigest {
				log.Infof("%s sbom %s is already attached to %s", r.Arch, ref, subject)
			} else {
				log.Infof("%s already has sbom %s attached, keeping it", subject, repo.Digest(existing.SBOMManifestDigest))
				r.SBOMDigest = existing.SBOMDigest
				r.SBOMManifestDigest = existing.SBOMManifestDigest
				r.MediaType = existing.MediaType
			}
			attached = append(attached, r)
			continue
		}

		if err := remote.Write(ref, img, remoteOpts...); err != nil {
			return nil, fmt.Errorf("failed to publish sbom referrer for %s: %w", r.Arch, err)
		}

		listed, err := isReferrer(subject, digest, remoteOpts...)
		if err != nil {
			return nil, fmt.Errorf("listing referrers of %s: %w", subject, err)
		}
		if !listed {
			log.Warnf("%s is not listed as a referrer of %s, registering it again", ref, subject)
			if err := remote.Put(ref, img, remoteOpts...); err != nil {
				return nil, fmt.Errorf("failed to register sbom referrer for %s: %w", r.Arch, err)
			}
			listed, err = isReferrer(subject, digest, remoteOpts...)
			if err != nil {
				return nil, fmt.Errorf("listing referrers of %s: %w", subject, err)
			}
			if !listed {
				return nil, fmt.Errorf("sbom %s is not listed as a referrer of %s", ref, subject)
			}
		}

		log.Infof("attached %s sbom %s to %s", r.Arch, ref, subject)
		attached = append(attached, r)
	}

	return attached, nil
}

func listReferrers(subject name.Digest, remoteOpts ...remote.Option) ([]v1.Descriptor, error) {
	idx, err := remote.Referrers(subject, remoteOpts...)
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	return im.Manifests, nil
}

func isReferrer(subject name.Digest, digest v1.Hash, remoteOpts ...remote.Option) (bool, error) {
	descs, err := listReferrers(subject, remoteOpts...)
	if err != nil {
		return false, err
	}
	for _, d := range descs {
		if d.Digest == digest {
			return true, nil
		}
	}
	return false, nil
}

// findSBOMReferrer returns the SPDX SBOM referrer among descs, preferring
// the one with the given digest, or nil if there is none. Registries may
// report the config media type as the artifact type of a referrer, so the
// manifests of such referrers are fetched to tell.
func findSBOMReferrer(repo name.Repository, descs []v1.Descriptor, digest v1.Hash, remoteOpts ...remote.Option) (*SBOMReferrer, error) {
	var found *SBOMReferrer
	for _, d := range descs {
		if d.Digest == digest {
			return &SBOMReferrer{SBOMManifestDigest: digest.String()}, nil
		}
		if d.MediaType.IsIndex() {
			continue
		}
		switch d.ArtifactType {
		case string(SPDXJSONMediaType), string(ggcrtypes.OCIEmptyJSON), "":
		default:
			continue
		}

		desc, err := remote.Get(repo.Digest(d.Digest.String()), remoteOpts...)
		if err != nil {
			return nil, err
		}
		var mf v1.Manifest
		if err := json.Unmarshal(desc.Manifest, &mf); err != nil {
			return nil, fmt.Errorf("parsing manifest %s: %w", d.Digest, err)
		}
		if mf.ArtifactType != string(SPDXJSONMediaType) {
			continue
		}
		if found != nil && found.SBOMManifestDigest < d.Digest.String() {
			continue
		}
		found = &SBOMReferrer{
			SBOMManifestDigest: d.Digest.String(),
			MediaType:          mf.ArtifactType,
		}
		if len(mf.Layers) > 0 {
			found.SBOMDigest = mf.Layers[0].Digest.String()
		}
	}
	return found, nil
}

func spdxSBOMForImage(sboms []types.SBOM, digest v1.Hash) (types.SBOM, bool) {
	for _, s := range sboms {
		if s.Format == spdxFormat && s.Arch != "" && s.Digest == digest {
			return s, true
		}
	}
	return types.SBOM{}, false
}

func subjectDescriptor(img v1.Image) (v1.Descriptor, error) {
	mt, err := img.MediaType()
	if err != nil {
		return v1.Descriptor{}, err
	}
	size, err := img.Size()
	if err != nil {
		return v1.Descriptor{}, err
	}
	digest, err := img.Digest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	return v1.Descriptor{MediaType: mt, Size: size, Digest: digest}, nil
}

func newSBOMReferrer(content []byte, title string, subject v1.Descriptor, created time.Time) (SBOMReferrer, error) {
	layer := static.NewLayer(content, SPDXJSONMediaType)
	layerDigest, err := layer.Digest()
	if err != nil {
		return SBOMReferrer{}, err
	}
	configDigest, configSize, err := v1.SHA256(bytes.NewReader(emptyConfig))
	if err != nil {
		return SBOMReferrer{}, err
	}

	manifest, err := json.Marshal(v1.Manifest{
		SchemaVersion: 2,
		MediaType:     ggcrtypes.OCIManifestSchema1,
		ArtifactType:  string(SPDXJSONMediaType),
		Config: v1.Descriptor{
			MediaType: ggcrtypes.OCIEmptyJSON,
			Size:      configSize,
			Digest:    configDigest,
		},
		Layers: []v1.Descriptor{{
			MediaType: SPDXJSONMediaType,
			Size:      int64(len(content)),
			Digest:    layerDigest,
			Annotations: map[string]string{
				titleAnnotation: title,
			},
		}},
		Annotations: map[string]string{
			createdAnnotation: created.UTC().Format(time.RFC3339),
		},
		Subject: &subject,
	})
	if err != nil {
		return SBOMReferrer{}, err
	}

	img, err := partial.CompressedToImage(&sbomArtifact{manifest: manifest, layer: layer})
	if err != nil {
		return SBOMReferrer{}, err
	}
	manifestDigest, err := img.Digest()
	if err != nil {
		return SBOMReferrer{}, err
	}

	return SBOMReferrer{
		SubjectDigest:      subject.Digest.String(),
		SBOMDigest:         layerDigest.String(),
		SBOMManifestDigest: manifestDigest.String(),
		MediaType:          string(SPDXJSONMediaType),
		image:              img,
	}, nil
}

type sbomArtifact struct {
	manifest []byte
	layer    v1.Layer
}

func (a *sbomArtifact) MediaType() (ggcrtypes.MediaType, error) {
	return ggcrtypes.OCIManifestSchema1, nil
}

func (a *sbomArtifact) RawConfigFile() ([]byte, error) {
	return emptyConfig, nil
}

func (a *sbomArtifact) RawManifest() ([]byte, error) {
	return a.manifest, nil
}

func (a *sbomArtifact) LayerByDigest(h v1.Hash) (partial.CompressedLayer, error) {
	d, err := a.layer.Digest()
	if err != nil {
		return nil, err
	}
	if h != d {
		return nil, fmt.Errorf("layer %s not found in sbom artifact", h)
	}
	return a.layer, nil
}

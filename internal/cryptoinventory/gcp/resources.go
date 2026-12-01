// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/url"
	"sort"
	"strings"

	inv "kryptkeeper/internal/cryptoinventory"
)

func lastSegment(s string) string { return s[strings.LastIndex(s, "/")+1:] }

type bucket struct {
	Name         string `json:"name"`
	Location     string `json:"location"`
	StorageClass string `json:"storageClass"`
	TimeCreated  string `json:"timeCreated"`
	Encryption   struct {
		DefaultKMSKeyName string `json:"defaultKmsKeyName"`
	} `json:"encryption"`
}

func (r *run) buckets(ctx context.Context, s *session) error {
	type page struct {
		Items         []bucket `json:"items"`
		NextPageToken string   `json:"nextPageToken"`
	}
	return list(ctx, s, s.opts.StorageBase, "/storage/v1/b", url.Values{"project": {r.project}},
		func(p *page) string { return p.NextPageToken },
		func(p *page) {
			for _, b := range p.Items {
				if b.Name == "" {
					continue
				}
				a := resource(SubtypeBucket, "projects/_/buckets/"+b.Name, b.Name, b.Location)
				setIf(a.Attributes, "location", b.Location)
				setIf(a.Attributes, "storage_class", b.StorageClass)
				setIf(a.Attributes, "created_at", b.TimeCreated)
				r.protected(a, b.Encryption.DefaultKMSKeyName)
			}
		})
}

type disk struct {
	Name              string `json:"name"`
	SelfLink          string `json:"selfLink"`
	Zone              string `json:"zone"`
	Region            string `json:"region"`
	Type              string `json:"type"`
	SizeGB            string `json:"sizeGb"`
	CreationTimestamp string `json:"creationTimestamp"`
	// Only the key's name is read; a customer-supplied raw key is never returned.
	DiskEncryptionKey struct {
		KMSKeyName string `json:"kmsKeyName"`
	} `json:"diskEncryptionKey"`
}

func (r *run) disks(ctx context.Context, s *session) error {
	type scoped struct {
		Disks []disk `json:"disks"`
	}
	type page struct {
		Items         map[string]scoped `json:"items"`
		NextPageToken string            `json:"nextPageToken"`
	}
	return list(ctx, s, s.opts.ComputeBase, "/compute/v1/projects/"+r.project+"/aggregated/disks", nil,
		func(p *page) string { return p.NextPageToken },
		func(p *page) {
			scopes := make([]string, 0, len(p.Items))
			for scope := range p.Items {
				scopes = append(scopes, scope)
			}
			sort.Strings(scopes)           // a stable order keeps runs comparable
			for _, scope := range scopes { // "zones/{z}" or "regions/{r}"
				group := p.Items[scope]
				for _, d := range group.Disks {
					if d.Name == "" {
						continue
					}
					where := lastSegment(scope)
					a := resource(SubtypeDisk, diskPath(d, r.project, scope), d.Name, regionOfZone(where))
					setIf(a.Attributes, "zone", where)
					setIf(a.Attributes, "disk_type", lastSegment(d.Type))
					setIf(a.Attributes, "size_gb", d.SizeGB)
					setIf(a.Attributes, "created_at", d.CreationTimestamp)
					r.protected(a, d.DiskEncryptionKey.KMSKeyName)
				}
			}
		})
}

// diskPath is the disk's resource path without the host.
func diskPath(d disk, project, scope string) string {
	if u, err := url.Parse(d.SelfLink); err == nil {
		if p := strings.TrimPrefix(u.Path, "/"); strings.Contains(p, "projects/") {
			return p[strings.Index(p, "projects/"):]
		}
	}
	return "projects/" + project + "/" + scope + "/disks/" + d.Name
}

// regionOfZone turns us-central1-a into us-central1; a region stays as it is.
func regionOfZone(where string) string {
	if i := strings.LastIndex(where, "-"); i > 0 && len(where)-i == 2 && where[i+1] >= 'a' && where[i+1] <= 'z' {
		return where[:i]
	}
	return where
}

func (r *run) datasets(ctx context.Context, s *session) error {
	type page struct {
		Datasets []struct {
			DatasetReference struct {
				DatasetID string `json:"datasetId"`
			} `json:"datasetReference"`
		} `json:"datasets"`
		NextToken string `json:"nextPageToken"`
	}
	var ids []string
	if err := list(ctx, s, s.opts.BigQueryBase, "/bigquery/v2/projects/"+r.project+"/datasets", nil,
		func(p *page) string { return p.NextToken },
		func(p *page) {
			for _, d := range p.Datasets {
				if len(d.DatasetReference.DatasetID) <= 1024 && pathNameRe.MatchString(d.DatasetReference.DatasetID) {
					ids = append(ids, d.DatasetReference.DatasetID)
				}
			}
		}); err != nil {
		return err
	}
	var failed error
	for _, id := range ids {
		var d struct {
			Location                string `json:"location"`
			CreationTime            string `json:"creationTime"`
			DefaultEncryptionConfig struct {
				KMSKeyName string `json:"kmsKeyName"`
			} `json:"defaultEncryptionConfiguration"`
		}
		a := resource(SubtypeDataset, "projects/"+r.project+"/datasets/"+id, id, "")
		err := s.get(ctx, s.opts.BigQueryBase, "/bigquery/v2/projects/"+r.project+"/datasets/"+esc(id), nil, &d)
		switch {
		case err != nil && denied(err):
			a.Encryption = inv.EncryptionUnknown
			a.Attributes["unreadable"] = []string{"encryption"}
			r.add(a)
		case err != nil:
			// Leaving the dataset out keeps its stored facts: the run is partial.
			failed = err
		default:
			a.Region = d.Location
			setIf(a.Attributes, "location", d.Location)
			setIf(a.Attributes, "created_at", d.CreationTime)
			r.protected(a, d.DefaultEncryptionConfig.KMSKeyName)
		}
	}
	return failed
}

func (r *run) sqlInstances(ctx context.Context, s *session) error {
	type page struct {
		Items []struct {
			Name                        string `json:"name"`
			Region                      string `json:"region"`
			DatabaseVersion             string `json:"databaseVersion"`
			State                       string `json:"state"`
			DiskEncryptionConfiguration struct {
				KMSKeyName string `json:"kmsKeyName"`
			} `json:"diskEncryptionConfiguration"`
			DiskEncryptionStatus struct {
				KMSKeyVersionName string `json:"kmsKeyVersionName"`
			} `json:"diskEncryptionStatus"`
		} `json:"items"`
		NextPageToken string `json:"nextPageToken"`
	}
	return list(ctx, s, s.opts.SQLBase, "/v1/projects/"+r.project+"/instances", nil,
		func(p *page) string { return p.NextPageToken },
		func(p *page) {
			for _, i := range p.Items {
				if i.Name == "" {
					continue
				}
				a := resource(SubtypeSQLInstance, "projects/"+r.project+"/instances/"+i.Name, i.Name, i.Region)
				setIf(a.Attributes, "location", i.Region)
				setIf(a.Attributes, "database_version", i.DatabaseVersion)
				setIf(a.Attributes, "instance_state", i.State)
				key := i.DiskEncryptionConfiguration.KMSKeyName
				if key == "" {
					// The status names the version in use even where the
					// configuration echo is empty.
					key = i.DiskEncryptionStatus.KMSKeyVersionName
				}
				r.protected(a, key)
			}
		})
}

func setIf(a inv.Attributes, k, v string) {
	if v != "" {
		a[k] = v
	}
}

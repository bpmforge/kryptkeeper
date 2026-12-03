// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"strings"

	inv "kryptkeeper/internal/cryptoinventory"
)

// SubtypeK8sCluster is shared by every provider's managed cluster (D-364).
const SubtypeK8sCluster = "k8s-cluster"

// ServiceGKE is opt-in: container.clusters.list is a permission older
// sources were never given.
const ServiceGKE = "gke"

type gkeCluster struct {
	Name                 string `json:"name"`
	Location             string `json:"location"`
	Status               string `json:"status"`
	CurrentMasterVersion string `json:"currentMasterVersion"`
	DatabaseEncryption   struct {
		State        string `json:"state"`
		KeyName      string `json:"keyName"`
		CurrentState string `json:"currentState"`
	} `json:"databaseEncryption"`
}

// gkeClusters reads projects.locations.clusters.list over every location
// (the "-" wildcard). databaseEncryption is application-layer encryption of
// Secrets in etcd with a Cloud KMS key; without it GKE still encrypts the disk
// under a Google key, but Secrets are not separately protected.
func (r *run) gkeClusters(ctx context.Context, s *session) error {
	var out struct {
		Clusters     []gkeCluster `json:"clusters"`
		MissingZones []string     `json:"missingZones"`
	}
	if err := s.get(ctx, s.opts.GKEBase, "/v1/projects/"+r.project+"/locations/-/clusters", nil, &out); err != nil {
		return err
	}
	for _, c := range out.Clusters {
		if c.Name == "" || !pathNameRe.MatchString(c.Name) || !locationRe.MatchString(c.Location) {
			continue
		}
		a := resource(SubtypeK8sCluster, "projects/"+r.project+"/locations/"+c.Location+"/clusters/"+c.Name, c.Name, regionOfZone(c.Location))
		a.State = c.Status
		a.Attributes["managed"], a.Attributes["provider"] = true, "gcp-gke"
		setIf(a.Attributes, "location", c.Location)
		setIf(a.Attributes, "kubernetes_version", c.CurrentMasterVersion)
		setIf(a.Attributes, "database_encryption_state", c.DatabaseEncryption.CurrentState)
		if strings.EqualFold(c.DatabaseEncryption.State, "ENCRYPTED") && c.DatabaseEncryption.KeyName != "" {
			a.Attributes["secrets_encryption"] = "kms"
			r.protected(a, c.DatabaseEncryption.KeyName)
			continue
		}
		a.Encryption = inv.EncryptionNone
		a.Attributes["secrets_encryption"] = "off"
		r.add(a)
	}
	if len(out.MissingZones) > 0 {
		// Clusters of an unreachable zone are not in the answer: a partial run
		// must not retire them.
		return errors.New("GKE could not list " + strings.Join(out.MissingZones, ", "))
	}
	return nil
}

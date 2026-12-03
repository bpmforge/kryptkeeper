// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"

	inv "kryptkeeper/internal/cryptoinventory"
)

// SubtypeK8sCluster is shared by every provider's managed cluster (D-364).
const SubtypeK8sCluster = "k8s-cluster"

// ServiceAKS is opt-in for the same reason as ServiceKeyVaultSecrets: it
// needs Microsoft.ContainerService read, which older sources were not given.
const ServiceAKS = "aks"

// aksAPI is the managedClusters list of the 2025-05-01 ARM API.
// https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/list
const aksAPI = "2025-05-01"

type managedCluster struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		KubernetesVersion string `json:"kubernetesVersion"`
		ProvisioningState string `json:"provisioningState"`
		SecurityProfile   struct {
			AzureKeyVaultKms struct {
				Enabled               bool   `json:"enabled"`
				KeyID                 string `json:"keyId"`
				KeyVaultNetworkAccess string `json:"keyVaultNetworkAccess"`
			} `json:"azureKeyVaultKms"`
		} `json:"securityProfile"`
	} `json:"properties"`
}

func (r *run) aksClusters(ctx context.Context) error {
	t, first, err := r.armList(ctx, "Microsoft.ContainerService/managedClusters", aksAPI)
	if err != nil {
		return err
	}
	clusters, err := list[managedCluster](ctx, r.s, t, first)
	for _, c := range clusters {
		a := resource(SubtypeK8sCluster, c.ID, c.Name, c.Location)
		a.State = c.Properties.ProvisioningState
		a.Attributes["managed"], a.Attributes["provider"] = true, "azure-aks"
		setAttr(a.Attributes, "kubernetes_version", c.Properties.KubernetesVersion)
		kms := c.Properties.SecurityProfile.AzureKeyVaultKms
		switch {
		case kms.Enabled && kms.KeyID != "":
			a.Attributes["secrets_encryption"] = "kms"
			a.Attributes["kms_key"] = keyNative(kms.KeyID)
			setAttr(a.Attributes, "key_vault_network_access", kms.KeyVaultNetworkAccess)
			a = r.protectedBy(a, kms.KeyID)
		case kms.Enabled:
			a = unresolvedKey(a)
			a.Attributes["secrets_encryption"] = "kms"
		default:
			a.Encryption = inv.EncryptionNone
			a.Attributes["secrets_encryption"] = "off"
		}
		r.add(a)
	}
	return err
}

func setAttr(a inv.Attributes, k, v string) {
	if v != "" {
		a[k] = v
	}
}

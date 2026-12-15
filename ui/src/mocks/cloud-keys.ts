// Stored cloud key inventory (GET /crypto/assets?kind=key). Metadata only; all
// identifiers are fake.
export const cloudKeyAssets = {
  data: {
    assets: [
      {
        id: "key-aws-1",
        kind: "key",
        source_id: "src-aws",
        native_id:
          "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        name: "payments-signing",
        subtype: "aws-kms-key",
        account: "111122223333",
        region: "us-east-1",
        algorithm: "RSA_2048",
        strength_bits: 2048,
        usage: "SIGN_VERIFY",
        state: "Enabled",
        custody: "customer_managed",
        rotation_enabled: false,
        pqc_readiness: "vulnerable",
        finding_count: 1,
        top_severity: "high",
      },
      {
        id: "key-gcp-1",
        kind: "key",
        source_id: "src-gcp",
        native_id:
          "projects/demo/locations/global/keyRings/prod/cryptoKeys/pqc-sig",
        name: "pqc-sig",
        subtype: "gcp-kms-key",
        account: "demo",
        region: "global",
        algorithm: "PQ_SIGN_ML_DSA_65",
        strength_bits: 192,
        usage: "ASYMMETRIC_SIGN",
        state: "ENABLED",
        custody: "customer_managed",
        rotation_enabled: false,
        pqc_readiness: "quantum_safe",
        finding_count: 0,
      },
      {
        id: "key-azure-1",
        kind: "key",
        source_id: "src-azure",
        native_id: "https://demo-vault.vault.azure.net/keys/app-wrap/0a1b2c3d",
        name: "app-wrap",
        subtype: "azure-keyvault-key",
        algorithm: "RSA",
        strength_bits: 3072,
        usage: "wrapKey",
        state: "Disabled",
        custody: "customer_managed",
        rotation_enabled: null,
        pqc_readiness: "vulnerable",
        finding_count: 0,
      },
    ],
  },
};

// SSH host and user keys (GET /inventory/ssh-keys).
export const sshKeyInventory = {
  data: {
    keys: [
      {
        provider: "ssh-host",
        key_type: "host",
        location: "web-1.example.test:22",
        key_id: "web-1.example.test:22/ssh-ed25519",
        algorithm: "ssh-ed25519",
        state: "active",
        rotation_enabled: false,
        created_at: "2026-11-20T08:00:00Z",
        pqc_readiness: "vulnerable",
      },
      {
        provider: "ssh-user",
        key_type: "user",
        location: "bastion:/home/deploy/.ssh/id_rsa",
        key_id: "SHA256:examplefingerprint",
        algorithm: "RSA_2048",
        state: "authorized",
        rotation_enabled: false,
        stale: true,
        pqc_readiness: "vulnerable",
      },
    ],
    next_cursor: "",
  },
};

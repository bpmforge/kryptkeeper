// Fields of the crypto policy form (W41-08). Ranges mirror the hub's
// ValidateSettings (internal/cryptoinventory/policy.go); the hub still checks
// them and its message is shown when it refuses.

export type NumberKey =
  | "max_rotation_days"
  | "secret_max_age_days"
  | "import_expiry_window_days"
  | "vault_keyring_max_age_days"
  | "account_secret_max_age_days"
  | "account_unused_days"
  | "disk_min_argon2_mib"
  | "keystore_min_mac_iterations"
  | "bt_min_le_key_bytes"
  | "bt_stale_bond_days";
export type BoolKey = "require_customer_managed_keys" | "secret_require_expiry" | "bt_require_sc_only";

export type NumberField = { key: NumberKey; label: string; hint: string; min: number; max: number };
type BoolField = { key: BoolKey; label: string; hint: string };
type Group = { title: string; subtitle: string; numbers: NumberField[]; bools: BoolField[] };

export const POLICY_GROUPS: Group[] = [
  {
    title: "Keys and secrets",
    subtitle: "Cloud keys, Vault and OpenBao, and secret managers.",
    numbers: [
      { key: "max_rotation_days", label: "Rotate keys at least every (days)", hint: "A key older than this without rotation is overdue.", min: 30, max: 3650 },
      { key: "secret_max_age_days", label: "Secrets older than this are stale (days)", hint: "Raises secret.stale.", min: 7, max: 3650 },
      { key: "import_expiry_window_days", label: "Warn before imported key material expires (days)", hint: "Raises key.imported_material_expiring.", min: 1, max: 365 },
      { key: "vault_keyring_max_age_days", label: "Vault or OpenBao keyring age limit (days)", hint: "Raises vault.keyring_not_rotated when automatic rotation is off.", min: 30, max: 3650 },
    ],
    bools: [
      { key: "require_customer_managed_keys", label: "Require customer-managed keys", hint: "Data encrypted with a provider-managed key raises resource.provider_managed_key." },
      { key: "secret_require_expiry", label: "Require an expiry on Azure Key Vault secrets", hint: "Raises secret.no_expiry." },
    ],
  },
  {
    title: "Accounts",
    subtitle: "Automation accounts on hosts.",
    numbers: [
      { key: "account_secret_max_age_days", label: "Rotate account secrets at least every (days)", hint: "Older local secrets are overdue.", min: 30, max: 3650 },
      { key: "account_unused_days", label: "Unused after (days without a login)", hint: "", min: 7, max: 3650 },
    ],
    bools: [],
  },
  {
    title: "Host encryption",
    subtitle: "Disks and key stores on hosts.",
    numbers: [
      { key: "disk_min_argon2_mib", label: "Smallest Argon2 memory for a disk key slot (MiB)", hint: "Raises disk.weak_kdf.", min: 8, max: 8192 },
      { key: "keystore_min_mac_iterations", label: "Fewest PKCS#12 MAC iterations", hint: "", min: 100, max: 10000000 },
    ],
    bools: [],
  },
  {
    title: "Bluetooth",
    subtitle: "Bonds on hosts that report them (preview).",
    numbers: [
      { key: "bt_min_le_key_bytes", label: "Shortest LE encryption key (bytes)", hint: "", min: 7, max: 16 },
      { key: "bt_stale_bond_days", label: "An unchanged bond is stale after (days)", hint: "", min: 30, max: 3650 },
    ],
    bools: [{ key: "bt_require_sc_only", label: "Require Secure Connections only mode", hint: "" }],
  },
];

export function rangeError(f: NumberField, raw: string): string | null {
  const v = Number(raw);
  if (raw.trim() === "" || !Number.isInteger(v)) return "Enter a whole number.";
  if (v < f.min || v > f.max) return `Between ${f.min.toLocaleString()} and ${f.max.toLocaleString()}.`;
  return null;
}


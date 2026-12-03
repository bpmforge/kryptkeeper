// W44-14: pure helpers for the Host encryption page and the per-host
// Encryption panel. Every value is a fact an agent or source reported; an
// unknown one is never shown as "Not encrypted".
import type { CryptoAsset, CryptoSource } from "./api";
import type { AgentInfo } from "./models";
import type { Tone } from "./cryptoEstate";

export const SUBTYPE = {
  volume: "host-volume",
  swap: "host-swap",
  luksKey: "luks-volume-key",
  bitlockerKey: "bitlocker-fvek",
  filevaultKey: "filevault-volume-key",
  k8s: "k8s-cluster",
  vaultServer: "vault-server",
  vaultKV: "vault-kv2-secret",
  vaultTransit: "vault-transit-key",
  azureSecret: "azure-keyvault-secret",
  gcpSecret: "gcp-secret",
} as const;

export const DB_SUBTYPES = [
  "db-postgres",
  "db-mysql",
  "db-mariadb",
  "db-mongodb",
  "db-mssql",
  "db-redis",
] as const;

export const VOLUME_KEY_SUBTYPES = [
  SUBTYPE.luksKey,
  SUBTYPE.bitlockerKey,
  SUBTYPE.filevaultKey,
] as const;

export const attr = (a: CryptoAsset, key: string): unknown =>
  (a.attributes ?? {})[key];

export const str = (v: unknown): string =>
  typeof v === "string" && v ? v : "";
export const num = (v: unknown): number | undefined =>
  typeof v === "number" ? v : undefined;
export const strList = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

export const dash = "—";
export const orDash = (v: unknown): string => {
  if (typeof v === "number") return String(v);
  return str(v) || dash;
};

// ---- Encryption state ------------------------------------------------------

export type EncView = { label: string; tone: Tone; reason?: string };

// "unknown" (and a missing value) means the reader could not tell. It carries
// the reason the reader gave and is never rendered as "Not encrypted".
export function encryptionView(a: CryptoAsset): EncView {
  switch (a.encryption) {
    case "none":
      return { label: "Not encrypted", tone: "danger" };
    case "host_fde":
      return { label: "Encrypted", tone: "success" };
    case "kms":
      return { label: "Customer key (KMS)", tone: "success" };
    case "provider_default":
      return { label: "Provider default", tone: "warning" };
    default: {
      if ((a.encryption as string) === "native")
        return { label: "Native encryption", tone: "success" };
      return {
        label: "Unknown",
        tone: "neutral",
        reason: str(attr(a, "unknown_reason")) || "The reader did not say why.",
      };
    }
  }
}

export const LAYER_LABELS: Record<string, string> = {
  luks1: "LUKS1",
  luks2: "LUKS2",
  plain: "Plain dm-crypt",
  bitlk: "BitLocker (dm-crypt)",
  tcrypt: "TrueCrypt or VeraCrypt",
  bitlocker: "BitLocker",
  filevault: "FileVault",
  "apple-hardware": "Apple hardware encryption",
  hardware: "Drive hardware encryption",
};
export const layerLabel = (l: unknown): string =>
  str(l) ? (LAYER_LABELS[str(l)] ?? str(l)) : dash;

export const UNLOCK_LABELS: Record<string, string> = {
  passphrase: "Passphrase",
  tpm: "TPM",
  tpm_pin: "TPM and PIN",
  tpm_startup_key: "TPM and startup key",
  tpm_pin_startup_key: "TPM, PIN and startup key",
  fido2: "FIDO2",
  pkcs11: "PKCS#11",
  network: "Network",
  recovery_key: "Recovery key",
  external_key: "External key",
  certificate: "Certificate",
  ad_account: "AD account",
  user_password: "User password",
  other: "Other",
};
export const unlockText = (v: unknown): string => {
  const l = strList(v);
  return l.length ? l.map((u) => UNLOCK_LABELS[u] ?? u).join(", ") : dash;
};

export const ROLE_LABELS: Record<string, string> = {
  os: "OS",
  data: "Data",
  boot: "Boot",
  removable: "Removable",
  not_local: "Not local",
};
export const roleLabel = (r: unknown): string =>
  str(r) ? (ROLE_LABELS[str(r)] ?? str(r)) : dash;

// The cipher is only known when the root half read the header; "" and
// "unknown" both mean it was not read.
export function cipherText(a: CryptoAsset): string {
  const c = str(attr(a, "cipher"));
  return !c || c === "unknown" ? "Unknown" : c;
}
export function keyBitsText(a: CryptoAsset): string {
  const b = num(attr(a, "key_bits")) ?? (a.strength_bits || undefined);
  return b ? `${b} bits` : "Unknown";
}
export function sizeText(v: unknown): string {
  const n = num(v);
  if (!n) return dash;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let x = n;
  let i = 0;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x >= 100 || i === 0 ? Math.round(x) : x.toFixed(1)} ${units[i]}`;
}

// The KDF list holds "slot0:argon2id:m=...KiB:t=..:p=.." strings.
export function kdfText(a: CryptoAsset): string {
  const l = strList(attr(a, "kdf"));
  if (!l.length) return "Unknown";
  const kinds = [...new Set(l.map((s) => s.split(":")[1] ?? s))];
  return kinds.join(", ");
}

// ---- Databases -------------------------------------------------------------

export const TECH_LABELS: Record<string, string> = {
  postgres: "PostgreSQL",
  mysql: "MySQL",
  mariadb: "MariaDB",
  mongodb: "MongoDB",
  mssql: "SQL Server",
  redis: "Redis",
};
export const techLabel = (a: CryptoAsset): string => {
  const t = str(attr(a, "tech")) || (a.subtype ?? "").replace(/^db-/, "");
  return TECH_LABELS[t] ?? (t || dash);
};

export const NATIVE_LABELS: Record<string, string> = {
  on: "On",
  off: "Off",
  partial: "Partial",
  unknown: "Unknown",
};
export const KEY_MANAGER_LABELS: Record<string, string> = {
  file_on_host: "Key file on this host",
  kmip: "KMIP server",
  vault: "Vault",
  cloud_kms: "Cloud KMS",
  none: "None",
  unknown: "Unknown",
};
export function nativeTone(v: unknown): Tone {
  if (v === "on") return "success";
  if (v === "partial") return "warning";
  if (v === "off") return "danger";
  return "neutral";
}

// ---- Kubernetes ------------------------------------------------------------

export const PROVIDER_ORDER_LABELS: Record<string, string> = {
  identity: "identity (plain text)",
  aescbc: "aescbc",
  aesgcm: "aesgcm",
  secretbox: "secretbox",
  kms: "kms",
};
export const SECRETS_ENCRYPTION_LABELS: Record<string, string> = {
  kms: "Customer KMS key",
  provider_default: "Provider default",
  off: "Off (plain text)",
  unknown: "Unknown",
};

// ---- Agent host reports ----------------------------------------------------

export type HostFileFacts = {
  path: string;
  kind: string;
  owner?: string;
  mode?: string;
  findings?: string[];
  key_protection?: string;
  key_protection_detail?: string;
  keystore?: {
    format?: string;
    bag_algorithms?: string[];
    mac_algorithm?: string;
    mac_iterations?: number;
    default_password?: boolean;
  };
};

export const storageStatus = (a: AgentInfo) => a.host_report?.storage_status ?? "";
export const headersStatus = (a: AgentInfo) => a.host_report?.headers_status ?? "";
export const hostFiles = (a: AgentInfo): HostFileFacts[] =>
  a.host_report?.files ?? [];

// Either status naming the root half as off or refused means the cipher, key
// size and unlock facts were not read.
export const NOT_COLLECTING = new Set(["disabled", "not_permitted"]);
export const needsOptIn = (a: AgentInfo): boolean =>
  a.type !== "mac" &&
  a.type !== "windows" &&
  (NOT_COLLECTING.has(storageStatus(a)) || NOT_COLLECTING.has(headersStatus(a)));

export const STATUS_LABELS: Record<string, string> = {
  ok: "Collecting",
  partial: "Partly collected",
  disabled: "Not opted in",
  not_permitted: "Sudo refused",
  unsupported: "Not supported on this OS",
  failed: "Collection failed",
  invalid: "Refused by the hub",
};
export const statusLabel = (s?: string): string =>
  s ? (STATUS_LABELS[s] ?? s) : "No status";

export const OPT_IN_STEPS: { text: string; code?: string }[] = [
  {
    text: "Set this in the agent settings file",
    code: "KRYPTKEEPER_STORAGE_POSTURE=true",
  },
  {
    text: "Install the line from the generated sudoers rule",
    code: "kryptkeeper-agent --generate-storage-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-storage",
  },
  {
    text: "Set its permissions",
    code: "sudo chmod 0440 /etc/sudoers.d/kryptkeeper-storage",
  },
  {
    text: "Check the syntax",
    code: "sudo visudo -cf /etc/sudoers.d/kryptkeeper-storage",
  },
  {
    text: "Set this on the agent's systemd unit",
    code: "NoNewPrivileges=false",
  },
  { text: "Restart the agent" },
];

// The agent's name and its host source's name differ by a platform suffix.
export function sourceForAgent(
  agent: AgentInfo,
  sources: CryptoSource[],
): CryptoSource | undefined {
  return sources.find(
    (s) =>
      (s.provider as string) === "host" &&
      (s.name === agent.name || (s.name ?? "").startsWith(`${agent.name} (`)),
  );
}

export const KEY_FILE_FINDING = /^(KEYFILE|KEYSTORE)_[A-Z_]+/;
export function keyFileFindingCodes(f: HostFileFacts): string[] {
  return (f.findings ?? [])
    .map((x) => KEY_FILE_FINDING.exec(x)?.[0] ?? "")
    .filter(Boolean);
}

export const KEY_PROTECTION_LABELS: Record<string, string> = {
  none: "No passphrase",
  pem_legacy: "Legacy PEM encryption",
  pkcs8: "Encrypted PKCS#8",
  openssh: "OpenSSH format",
  der_or_other: "DER or other",
  unreadable: "Unreadable",
};
export function keyProtectionTone(p?: string): Tone {
  if (p === "none") return "warning";
  if (p === "pem_legacy") return "warning";
  if (p === "pkcs8" || p === "openssh") return "success";
  return "neutral";
}

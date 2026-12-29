import type { CryptoAsset, CryptoSource } from "./api";
import { canManageDiscovery } from "./auth";

// Labels, tones and plain-language translations for the Crypto estate pages
// (W41-09). Kept out of the .tsx files so react-refresh stays happy and the
// pages share one vocabulary.

export type Tone = "neutral" | "warning" | "danger" | "success" | "info";

export const CRYPTO_SOURCES_PATH = "/crypto-sources";
export const CLOUD_KEYS_PATH = "/inventory/keys";
export const DATA_ENCRYPTION_PATH = "/data-encryption";

export const keyPath = (id: string) =>
  `${CLOUD_KEYS_PATH}/${encodeURIComponent(id)}`;

// Writing a source needs discovery.manage; the same helper hides the write
// controls on Discovery.
export const canWriteCryptoSources = canManageDiscovery;

export const CUSTODY_LABELS: Record<string, string> = {
  customer_managed: "Customer managed",
  provider_managed: "Provider managed",
  provider_owned: "Provider owned",
  imported: "Imported",
  hsm: "HSM",
  external: "External",
};
export const custodyLabel = (c?: string) =>
  c ? (CUSTODY_LABELS[c] ?? c) : "Unknown";

export function custodyTone(c?: string): Tone {
  switch (c) {
    case "customer_managed":
    case "hsm":
      return "success";
    case "imported":
    case "external":
      return "info";
    case "provider_owned":
    case "provider_managed":
      return "warning";
    default:
      return "neutral";
  }
}

export const ENCRYPTION_LABELS: Record<string, string> = {
  none: "Not encrypted",
  provider_default: "Provider default",
  kms: "Customer key (KMS)",
  dsse: "Double encrypted",
  unknown: "Unknown",
};
export const encryptionLabel = (e?: string) =>
  e ? (ENCRYPTION_LABELS[e] ?? e) : "Unknown";

export function encryptionTone(e?: string): Tone {
  switch (e) {
    case "none":
      return "danger";
    case "provider_default":
      return "warning";
    case "kms":
    case "dsse":
      return "success";
    default:
      return "neutral";
  }
}

export const QUANTUM_LABELS: Record<string, string> = {
  quantum_safe: "Quantum safe",
  quantum_weakened: "Weakened",
  vulnerable: "Vulnerable",
  unknown: "Unknown",
};
export const quantumLabel = (q?: string) =>
  q ? (QUANTUM_LABELS[q] ?? q) : "Unknown";

export function quantumTone(q?: string): Tone {
  if (q === "quantum_safe") return "success";
  if (q === "quantum_weakened") return "warning";
  if (q === "vulnerable") return "danger";
  return "neutral";
}

export function severityTone(s?: string): Tone {
  switch (s) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "info";
    default:
      return "neutral";
  }
}
const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};
export const severityRank = (s?: string) => SEVERITY_RANK[s ?? ""] ?? 0;
export const severityLabel = (s?: string) =>
  s ? s.charAt(0).toUpperCase() + s.slice(1) : "None";

export const NOT_VISIBLE = "not_visible";
export const isNotVisible = (a?: CryptoAsset) => a?.state === NOT_VISIBLE;
export const stateLabel = (state?: string) =>
  state === NOT_VISIBLE
    ? "Not visible to this account"
    : state
      ? state.charAt(0).toUpperCase() + state.slice(1)
      : "Unknown";
export function stateTone(state?: string): Tone {
  const s = (state ?? "").toLowerCase().replace(/[^a-z]/g, "");
  if (s === "enabled" || s === "active") return "success";
  if (s === NOT_VISIBLE.replace("_", "")) return "warning";
  if (s.includes("pending") || s.includes("destroy") || s.includes("delet"))
    return "danger";
  if (s === "disabled") return "warning";
  return "neutral";
}

export const PROVIDER_LABELS: Record<string, string> = {
  aws: "AWS",
  azure: "Azure",
  gcp: "GCP",
  vault: "Vault or OpenBao",
};
export const providerLabel = (p?: string) =>
  p ? (PROVIDER_LABELS[p] ?? p) : "Unknown";

// Asset subtypes are "<provider>-<service>-<thing>" (aws-kms-key, s3-bucket);
// the provider is only reliably known through the source.
export function assetProvider(
  a: CryptoAsset,
  sources: Map<string, CryptoSource>,
): string {
  const fromSource = sources.get(a.source_id ?? "")?.provider;
  if (fromSource) return fromSource;
  const prefix = (a.subtype ?? "").split("-")[0];
  return prefix in PROVIDER_LABELS ? prefix : "";
}

export function rotationLabel(a: CryptoAsset): string {
  if (a.rotation_enabled === null || a.rotation_enabled === undefined)
    return "Not applicable";
  if (!a.rotation_enabled) return "Off";
  return a.rotation_days ? `Enabled every ${a.rotation_days} days` : "Enabled";
}
export function rotationTone(a: CryptoAsset): Tone {
  if (a.rotation_enabled === null || a.rotation_enabled === undefined)
    return "neutral";
  return a.rotation_enabled ? "success" : "warning";
}

export const strengthLabel = (bits?: number) =>
  bits && bits > 0 ? `${bits} bits` : "unknown";

// Cloud identifiers (ARNs, resource paths) are long; keep both ends and
// expose the full value through title + copy.
export function middleTruncate(v: string, max = 40): string {
  if (v.length <= max) return v;
  const head = Math.ceil((max - 1) * 0.45);
  const tail = max - 1 - head;
  return `${v.slice(0, head)}…${v.slice(v.length - tail)}`;
}

export function formatWhen(iso?: string): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(d);
}

const RELATIVE = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
export function relativeTime(iso?: string, now = Date.now()): string {
  if (!iso) return "never";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const diffSec = Math.round((t - now) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 60) return RELATIVE.format(diffSec, "second");
  if (abs < 3600) return RELATIVE.format(Math.round(diffSec / 60), "minute");
  if (abs < 86400) return RELATIVE.format(Math.round(diffSec / 3600), "hour");
  return RELATIVE.format(Math.round(diffSec / 86400), "day");
}

// ---- Sources ---------------------------------------------------------------

export const ERROR_CLASS_TEXT: Record<string, string> = {
  access_denied: "The credentials were refused for part of the account",
  identity_mismatch:
    "The credentials belong to a different account than the source is pinned to",
  credential_unavailable:
    "The credential this source points to could not be loaded",
  identity_unavailable:
    "The hub could not work out which account the credentials belong to",
  invalid_source: "The source settings are not valid for this provider",
  timeout: "The cloud provider took too long to answer",
  unreachable: "The hub could not reach the cloud provider",
  not_supported: "Part of this source is not supported by the provider API",
  internal: "The refresh failed inside the hub",
};
export const errorClassText = (c?: string) =>
  c ? (ERROR_CLASS_TEXT[c] ?? c) : "";

export type SourceStatus = {
  label: string;
  tone: Tone;
};
export function sourceStatus(s: CryptoSource): SourceStatus {
  if (s.running) return { label: "Running", tone: "info" };
  switch (s.last_status) {
    case "ok":
      return { label: "OK", tone: "success" };
    case "partial":
      return { label: "Partial", tone: "warning" };
    case "failed":
      return { label: "Failed", tone: "danger" };
    default:
      // A repository is filled by code scan uploads, not by a refresh, so
      // "waiting" would never clear.
      if (s.provider === "repository") return { label: "Updated by code scans", tone: "neutral" };
      return { label: "Waiting for first refresh", tone: "neutral" };
  }
}

export function scopeSummary(s: CryptoSource): string {
  const sc = s.scope ?? {};
  const parts: string[] = [];
  if (s.provider === "aws") {
    parts.push(sc.regions?.length ? sc.regions.join(", ") : "default region");
  } else if (s.provider === "azure") {
    if (sc.subscription_id) parts.push(`subscription ${sc.subscription_id}`);
    if (sc.vault_urls?.length)
      parts.push(`${sc.vault_urls.length} vault URL(s)`);
  } else if (s.provider === "gcp") {
    if (sc.project_id) parts.push(`project ${sc.project_id}`);
    if (sc.key_rings?.length) parts.push(`${sc.key_rings.length} key ring(s)`);
  } else if (s.provider === "vault") {
    if (s.endpoint_url) parts.push(s.endpoint_url);
    if (sc.kv_mounts?.length) parts.push(`KV ${sc.kv_mounts.join(", ")}`);
    if (sc.transit_mounts?.length)
      parts.push(`transit ${sc.transit_mounts.join(", ")}`);
  }
  parts.push(sc.services?.length ? sc.services.join(", ") : "all services");
  return parts.join(" · ");
}

// eks, keyvault_secrets, aks, secretmanager and gke are opt-in: naming no
// services leaves them off (W44).
export const SERVICES: Record<"aws" | "azure" | "gcp" | "vault", string[]> = {
  aws: [
    "kms",
    "s3",
    "ebs",
    "rds",
    "dynamodb",
    "secretsmanager",
    "sqs",
    "sns",
    "efs",
    "eks",
  ],
  azure: ["keyvault", "storage", "disks", "sql", "keyvault_secrets", "aks"],
  gcp: ["kms", "storage", "disks", "bigquery", "sql", "secretmanager", "gke"],
  vault: ["server", "kv", "transit"],
};

// ---- Errors ----------------------------------------------------------------

export function errorStatus(e: unknown): number | undefined {
  return (e as { status?: number } | null)?.status;
}

export function errorState(e: unknown): { title: string; message: string } {
  const status = errorStatus(e);
  if (status === 403)
    return {
      title: "Access denied",
      message: "Your role can't view the crypto inventory.",
    };
  if (status === 503)
    return {
      title: "Not available",
      message: "The crypto inventory is not available on this hub.",
    };
  return {
    title: "Could not load",
    message:
      e instanceof Error && e.message
        ? e.message
        : "The crypto inventory could not be loaded.",
  };
}

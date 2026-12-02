// W43-06: pure helpers for the Bluetooth page. Bond assets carry a salted
// device reference and facts, never a name or a full address.
import type { CryptoAsset } from "./api";

export const PAIRING_CLASSES = [
  "debug",
  "legacy",
  "unauthenticated",
  "authenticated_p256",
  "authenticated_p192",
  "unknown",
] as const;
export type PairingClass = (typeof PAIRING_CLASSES)[number];

export const PAIRING_LABELS: Record<PairingClass, string> = {
  debug: "Debug key",
  legacy: "Legacy pairing",
  unauthenticated: "Unauthenticated (Just Works)",
  authenticated_p256: "Authenticated, P-256",
  authenticated_p192: "Authenticated, P-192",
  unknown: "Unknown",
};

export const PAIRING_HINTS: Record<PairingClass, string> = {
  debug: "The debug private key is public, so anyone who captured the link can decrypt it.",
  legacy: "Legacy or PIN pairing can be broken from a recorded pairing.",
  unauthenticated: "No protection against an active attacker.",
  authenticated_p256: "Pairing rests on P-256 key agreement, which a quantum computer breaks.",
  authenticated_p192: "Pairing rests on P-192 key agreement, below every policy floor.",
  unknown: "The key type was not reported.",
};

export function pairingTone(c: PairingClass): "danger" | "warning" | "neutral" | "info" {
  if (c === "debug" || c === "legacy") return "danger";
  if (c === "unauthenticated" || c === "authenticated_p192") return "warning";
  if (c === "authenticated_p256") return "info";
  return "neutral";
}

const num = (v: unknown): number | undefined =>
  typeof v === "number" ? v : undefined;
const inList = (v: number | undefined, ...xs: number[]) =>
  v !== undefined && xs.includes(v);

// Mirrors BondPairingClass in internal/cryptoinventory/bondclass.go, which
// checks the classes in this order.
export function bondPairingClass(attrs: Record<string, unknown> = {}): PairingClass {
  const classic = num(attrs.classic_key_type);
  const pin = num(attrs.pin_length) ?? 0;
  const le = [num(attrs.le_key_type), num(attrs.peripheral_key_type)].filter(
    (v): v is number => v !== undefined,
  );
  const anyLE = (...xs: number[]) => le.some((v) => xs.includes(v));
  if (classic === 3 || anyLE(4)) return "debug";
  if (inList(classic, 0, 1, 2, 6) || pin > 0 || anyLE(0, 1)) return "legacy";
  if (inList(classic, 4, 7) || anyLE(2)) return "unauthenticated";
  if (classic === 5) return "authenticated_p192";
  if (classic === 8 || anyLE(3)) return "authenticated_p256";
  return "unknown";
}

// First 8 hex of the device reference; nothing longer is ever rendered.
export function shortRef(ref?: string): string {
  return (ref ?? "").slice(0, 8);
}

export const isBond = (a: CryptoAsset) => a.subtype === "bt-bond";
export const isAdapter = (a: CryptoAsset) => a.subtype === "bt-adapter";

export function attr(a: CryptoAsset, key: string): unknown {
  return (a.attributes ?? {})[key];
}

export function yesNo(v: unknown): string {
  return v === true ? "Yes" : v === false ? "No" : "Unknown";
}

export function leKeySize(a: CryptoAsset): string {
  const n = num(attr(a, "le_enc_size")) ?? num(attr(a, "peripheral_enc_size"));
  return n === undefined ? "—" : `${n} bytes`;
}

export function keyTypes(a: CryptoAsset): string {
  const parts: string[] = [];
  const c = num(attr(a, "classic_key_type"));
  if (c !== undefined) parts.push(`classic ${c}`);
  const l = num(attr(a, "le_key_type"));
  if (l !== undefined) parts.push(`LE ${l}`);
  const p = num(attr(a, "peripheral_key_type"));
  if (p !== undefined) parts.push(`LE peripheral ${p}`);
  return parts.length ? parts.join(", ") : "—";
}

// Statuses that mean the host has not collected anything: show the opt-in
// steps, never "no bonds".
export const NOT_COLLECTING = new Set(["", "disabled", "not_permitted"]);

export const STATUS_LABELS: Record<string, string> = {
  ok: "Collecting",
  partial: "Partly collected",
  disabled: "Not opted in",
  not_permitted: "Sudo refused",
  no_adapter: "No adapter",
  unsupported: "Not supported on this OS",
  failed: "Collection failed",
  invalid: "Refused by the hub",
};

export function statusLabel(s?: string): string {
  return s ? (STATUS_LABELS[s] ?? s) : "No status";
}

export const OPT_IN_STEPS: { text: string; code?: string }[] = [
  { text: "Set this in the agent environment file", code: "KRYPTKEEPER_BLUETOOTH_POSTURE=true" },
  {
    text: "Generate the sudoers rule",
    code: "kryptkeeper-agent --generate-bluetooth-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-bluetooth",
  },
  { text: "Set its permissions", code: "sudo chmod 0440 /etc/sudoers.d/kryptkeeper-bluetooth" },
  { text: "Check the syntax", code: "sudo visudo -cf /etc/sudoers.d/kryptkeeper-bluetooth" },
  { text: "Restart the agent" },
];

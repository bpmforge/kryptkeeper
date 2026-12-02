// W43-14: display helpers for automation accounts, the Access tab and the
// privilege plan. Metadata only: no secret reaches any of these shapes.
import { formatWhen, relativeTime } from "./cryptoEstate";

export const DAY_MS = 86_400_000;

export const CLASS_LABELS: Record<string, string> = {
  root: "Root",
  sudo_all: "Sudo (all commands)",
  sudo_limited: "Sudo (limited)",
  scoped: "Scoped",
  unprivileged: "Unprivileged",
  none: "None",
  unknown: "Unknown",
};

export const classLabel = (c?: string) =>
  c ? (CLASS_LABELS[c] ?? c.replace(/_/g, " ")) : "—";

export function classTone(c?: string): "danger" | "warning" | "success" | "neutral" {
  if (c === "root" || c === "sudo_all") return "danger";
  if (c === "sudo_limited") return "warning";
  if (c === "scoped" || c === "unprivileged" || c === "none") return "success";
  return "neutral";
}

export const FINDING_LABELS: Record<string, string> = {
  "account.standing_superuser": "Standing super-admin",
  "account.broader_than_needed": "Broader than needed",
  "account.bootstrap_not_disabled": "Bootstrap not confirmed disabled",
  "account.never_rotated": "Never rotated",
  "account.secret_age_exceeded": "Secret too old",
  "account.unused": "Unused",
  "account.orphaned": "Orphaned",
  "account.long_lived_cloud_key": "Long-lived cloud key",
};
export const findingLabel = (code: string) => FINDING_LABELS[code] ?? code;

// A marker the hub could only estimate says so: "about 12 days ago".
export function secretAge(iso?: string, approx?: boolean, now = Date.now()): string {
  if (!iso) return "Unknown";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "Unknown";
  const days = Math.max(0, Math.floor((now - t) / DAY_MS));
  const base = days === 0 ? "today" : days === 1 ? "1 day old" : `${days} days old`;
  return approx ? `about ${base}` : base;
}

export const lastUse = (iso?: string) => (iso ? relativeTime(iso) : "Never");
export { formatWhen };

export type BootstrapView = { label: string; tone: "info" | "warning" | "danger" | "neutral" };

// The countdown on an account page: days left of an active bootstrap, or the
// terminal state.
export function bootstrapView(
  state?: string,
  expiresAt?: string,
  now = Date.now(),
): BootstrapView | null {
  if (!state || state === "none") return null;
  if (state === "active") {
    const t = Date.parse(expiresAt ?? "");
    if (Number.isNaN(t)) return { label: "Bootstrap, active", tone: "info" };
    const days = Math.ceil((t - now) / DAY_MS);
    if (days <= 0) return { label: "Bootstrap, expires today", tone: "danger" };
    return {
      label: `Bootstrap, ${days} ${days === 1 ? "day" : "days"} left`,
      tone: days <= 2 ? "warning" : "info",
    };
  }
  if (state === "expired") return { label: "Bootstrap expired", tone: "neutral" };
  if (state === "retired") return { label: "Bootstrap removed early", tone: "neutral" };
  return { label: `Bootstrap ${state}`, tone: "neutral" };
}

export const ACCOUNTS_PATH = "/automation-accounts";
export const accountPath = (id: string) =>
  `${ACCOUNTS_PATH}/${encodeURIComponent(id)}`;
export const PRIVILEGE_PLAN_PATH = "/privilege-plan";

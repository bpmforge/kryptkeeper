import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { canManageUsers, useAuthz } from "../lib/auth";
import { fetchJSON } from "../lib/api";
import type { paths } from "../generated/api-types";

type Readiness =
  paths["/system/upgrade-readiness"]["get"]["responses"]["200"]["content"]["application/json"]["data"];
type Finding = Readiness["findings"][number];

const getUpgradeReadiness = () =>
  fetchJSON<{ data: Readiness }>("/system/upgrade-readiness").then(
    (r) => r.data,
  );

// What a dismissal covers: the check ids and counts. A new or growing finding
// changes it, so the banner returns instead of staying hidden for good.
function readinessSignature(findings: Finding[]) {
  return findings.map((f) => `${f.id}:${f.count}`).join("|");
}

const storageKey = (principal: string) =>
  `kk.upgrade-banner.dismissed.${principal}`;

function readDismissed(principal: string): string | null {
  try {
    return window.localStorage.getItem(storageKey(principal));
  } catch {
    return null;
  }
}

function writeDismissed(principal: string, signature: string) {
  try {
    window.localStorage.setItem(storageKey(principal), signature);
  } catch {
    // Storage can be blocked; the banner then returns on the next load.
  }
}

// Admins see what 2.0 changes for this install until they dismiss it (D-375).
export function UpgradeBanner() {
  const authz = useAuthz();
  const principal = authz.data?.principal ?? "";
  const isAdmin = canManageUsers(authz.data?.role, authz.data?.scopes);
  const [dismissedNow, setDismissedNow] = useState<string | null>(null);
  const report = useQuery({
    queryKey: ["upgrade-readiness"],
    queryFn: getUpgradeReadiness,
    enabled: isAdmin,
    staleTime: 10 * 60_000,
    retry: false,
  });

  const findings = report.data?.findings ?? [];
  if (!isAdmin || findings.length === 0) return null;
  const signature = readinessSignature(findings);
  if (dismissedNow === signature || readDismissed(principal) === signature) {
    return null;
  }

  return (
    <div
      role="status"
      data-testid="upgrade-banner"
      className="flex flex-wrap items-start justify-between gap-2 border-b border-amber-500/40 bg-amber-500/10 px-4 py-2 text-sm text-foreground"
    >
      <div>
        <strong>Before you upgrade to 2.0.</strong> This install uses things 2.0
        removes or changes:
        <ul className="mt-1 list-disc pl-5">
          {findings.map((f) => (
            <li key={f.id}>
              {f.title} ({f.count}): {f.names.join(", ")}
              {f.count > f.names.length
                ? `, and ${f.count - f.names.length} more`
                : ""}
              . {f.action}
            </li>
          ))}
        </ul>
        <p className="mt-1 text-muted-foreground">
          <code>kryptkeeper doctor upgrade</code> prints the same list.
        </p>
      </div>
      <button
        type="button"
        className="rounded border border-border px-2 py-1 hover:bg-muted"
        onClick={() => {
          writeDismissed(principal, signature);
          setDismissedNow(signature);
        }}
      >
        Dismiss
      </button>
    </div>
  );
}

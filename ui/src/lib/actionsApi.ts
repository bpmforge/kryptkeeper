import type { components } from "../generated/api-types";
import { fetchJSON, queryString } from "./api";
import type { PendingAction } from "./models";

// Console client for the 1.8 acting engine (W46-13, D-379, D-382). Routes
// whose shapes are not yet in the generated types (suggestions, dry run,
// proposals, test write access, settings) are typed here by hand from the
// hub handlers; the runs routes use the generated types.

export type ActionRun = components["schemas"]["ActionRun"];
export type ActionRunPlan = components["schemas"]["ActionRunPlan"];
export type ActionPlanStep = components["schemas"]["ActionRunPlanStep"];
export type ActionRunState = NonNullable<ActionRun["state"]>;

export type ActionPlanView = {
  plan: ActionRunPlan;
  plan_hash: string;
  warning?: string;
  suggested: boolean;
  finding_code?: string;
};

export type ActionSuggestion = {
  type: string;
  asset_id: string;
  source_id: string;
  resource_id: string;
  finding_code: string;
  rationale: string;
};

export type ActionProposalResult = {
  id: string;
  status: string;
  action_type: string;
  proposed_by: string;
  rationale: string;
  created_at: string;
  plan_view: ActionPlanView;
};

export type WriteAccessState = "matches" | "wider" | "cannot_tell";
export type WriteAccessResult = {
  state: WriteAccessState;
  extra?: string[];
  missing?: string[];
  reason?: string;
};

// Settings: adjust here if the hub's settings route differs. A write
// credential is only ever a reference (a name in the credential store), and
// the console never receives or sends a secret value.
export type ActionSourceSetting = {
  source_id: string;
  name?: string;
  provider?: string;
  enabled: boolean;
  write_credential_ref?: string;
};
export type ActionLimits = {
  max_open_per_source: number;
  max_runs_per_day_per_source: number;
  observation_window_days: number;
  rollback_grace_hours: number;
};
export type ActionSettings = {
  tenant_enabled: boolean;
  // True while KRYPTKEEPER_ACTIONS_DISABLED is set on the hub.
  kill_switch: boolean;
  sources: ActionSourceSetting[];
  limits: ActionLimits;
};
export type ActionSettingsPatch = {
  tenant_enabled?: boolean;
  sources?: {
    source_id: string;
    enabled?: boolean;
    write_credential_ref?: string;
  }[];
};
export type ActionSettingsPatchResult = {
  settings?: ActionSettings;
  // Set when the change was filed for a second approver (D-379).
  pending_action_id?: string;
};

// ACTING_TYPES are the types the asset-based propose dialog offers. The host
// and credential types (access.*) name a managed target or a stored credential,
// not an inventory asset: they are labelled here for the run and approval views
// and filed through POST /actions/proposals with resource_id (no dialog in 1.9).
export const ACTING_TYPES = [
  "crypto.key.enable_rotation",
  "crypto.default_encryption.set",
] as const;

const TYPE_LABELS: Record<string, string> = {
  "crypto.key.enable_rotation": "Turn on key rotation",
  "crypto.default_encryption.set": "Set default encryption",
  "access.stepdown.apply": "Step down a host to a narrow account",
  "access.credential.rotate": "Rotate a stored credential",
  "access.credential.retire": "Retire a replaced credential",
};
export const actionTypeLabel = (t?: string) =>
  t ? (TYPE_LABELS[t] ?? t) : "Unknown action";

export const isActingType = (t?: string) =>
  !!t && (t.startsWith("crypto.") || t.startsWith("access."));

export const STATE_LABELS: Record<ActionRunState, string> = {
  approved: "Approved",
  running: "Running",
  verifying: "Verifying",
  done: "Done",
  rolling_back: "Rolling back",
  rolled_back: "Rolled back",
  needs_attention: "Needs attention",
  precondition_failed: "Precondition failed",
  cancelled: "Cancelled",
};
export const STATE_HELP: Record<ActionRunState, string> = {
  approved: "Approved and waiting for a worker.",
  running: "Applying the plan's steps in order.",
  verifying: "Reading the resource back to compare it with the plan.",
  done: "Applied and verified.",
  rolling_back: "Restoring the recorded prior state.",
  rolled_back: "The change was undone; the resource is as it was.",
  needs_attention: "The undo did not finish. Check the resource by hand.",
  precondition_failed: "The resource changed since the plan; nothing was written.",
  cancelled: "Stopped before any write.",
};
export const IN_PROGRESS: ActionRunState[] = [
  "approved",
  "running",
  "verifying",
  "rolling_back",
];
export type Tone = "neutral" | "warning" | "danger" | "success" | "info";
export function stateTone(s?: string): Tone {
  switch (s) {
    case "done":
      return "success";
    case "approved":
    case "running":
    case "verifying":
    case "rolling_back":
      return "info";
    case "rolled_back":
    case "cancelled":
      return "neutral";
    case "needs_attention":
    case "precondition_failed":
      return "danger";
    default:
      return "neutral";
  }
}
export const stateLabel = (s?: string) =>
  s ? (STATE_LABELS[s as ActionRunState] ?? s) : "Unknown";

export const CLASS_LABELS: Record<string, string> = {
  A: "Class A: reversible, the prior state is recorded",
  B: "Class B: compensated, the old object is kept for a time",
};

// The host and credential types are Preview (docs/release/PREVIEW_REGISTER.md),
// except rotating an AppRole secret id. A run carries the hub's own `preview`;
// this is for a proposal, which only carries its plan.
export function isPreviewAction(type?: string, credentialKind?: string): boolean {
  if (type === "access.stepdown.apply" || type === "access.credential.retire") return true;
  return type === "access.credential.rotate" && credentialKind !== "approle";
}

// Azure and Google executors are Preview in 1.8.
export function isPreviewProvider(...hints: (string | undefined)[]): boolean {
  return hints.some((h) => !!h && /azure|google|gcp/i.test(h));
}

export const WRITE_ACCESS_TEXT: Record<WriteAccessState, string> = {
  matches: "Matches: the write identity holds exactly the published permissions.",
  wider: "Wider: the write identity can do more than the published permissions.",
  cannot_tell: "Cannot tell: the hub could not read the identity's policy.",
};

// A pending action's plan, when it is an acting proposal.
export function pendingPlan(a: PendingAction): {
  plan?: ActionRunPlan;
  plan_hash?: string;
} {
  const p = (a.params ?? {}) as { plan?: ActionRunPlan; plan_hash?: string };
  return { plan: p.plan, plan_hash: p.plan_hash };
}

// The blocking warning an executor put in a plan (same rule as the hub).
export function planWarning(plan?: ActionRunPlan): string {
  if (!plan) return "";
  return plan.after?.warning || plan.steps?.[0]?.params?.warning || "";
}

const RUNS_LIMIT = 50;

export const actionsApi = {
  suggestions: (assetId: string) =>
    fetchJSON<{ data?: ActionSuggestion[] }>(
      `/actions/suggestions${queryString({ asset_id: assetId })}`,
    ),
  dryRun: (assetId: string, actionType: string) =>
    fetchJSON<{ data?: ActionPlanView }>("/actions/dry-run", {
      method: "POST",
      body: JSON.stringify({ asset_id: assetId, action_type: actionType }),
    }),
  propose: (assetId: string, actionType: string, rationale?: string) =>
    fetchJSON<{ data?: ActionProposalResult }>("/actions/proposals", {
      method: "POST",
      body: JSON.stringify({
        asset_id: assetId,
        action_type: actionType,
        ...(rationale ? { rationale } : {}),
      }),
    }),
  testWriteAccess: (sourceId: string) =>
    fetchJSON<{ data?: WriteAccessResult }>("/actions/test-write-access", {
      method: "POST",
      body: JSON.stringify({ source_id: sourceId }),
    }),
  // The approve call carries the plan hash the approver saw.
  approve: (id: string, planHash: string) =>
    fetchJSON<{ data?: { status?: string; result?: unknown } }>(
      `/pending-actions/${encodeURIComponent(id)}/approve`,
      { method: "POST", body: JSON.stringify({ plan_hash: planHash }) },
    ),
  runs: (state?: string) =>
    fetchJSON<{ data?: ActionRun[] }>(
      `/actions/runs${queryString({ state, limit: RUNS_LIMIT })}`,
    ),
  run: (id: string) =>
    fetchJSON<{ data?: ActionRun }>(`/actions/runs/${encodeURIComponent(id)}`),
  undo: (id: string) =>
    fetchJSON<{
      data?: { run_id?: string; pending_action_id?: string; plan_hash?: string };
    }>(`/actions/runs/${encodeURIComponent(id)}/undo`, { method: "POST" }),
  settings: () => fetchJSON<{ data?: ActionSettings }>("/actions/settings"),
  updateSettings: (patch: ActionSettingsPatch) =>
    fetchJSON<{ data?: ActionSettingsPatchResult }>("/actions/settings", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
};

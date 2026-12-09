import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { OctagonX, Power, PowerOff, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "../lib/api";
import { canDecidePendingActions, canManageUsers, useAuthz } from "../lib/auth";
import type { PendingAction } from "../lib/models";
import {
  IN_PROGRESS,
  actionTypeLabel,
  actionsApi,
  isActingType,
  isPreviewAction,
  isPreviewProvider,
  pendingPlan,
  planWarning,
  stateLabel,
  stateTone,
  type ActionRun,
  type ActionSettings,
} from "../lib/actionsApi";
import { Badge, Button, Input, Panel, StateMessage, formatDateTime } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { PreviewBadge } from "../components/CryptoBadges";
import { PlanView } from "./ActionsPlanView";
import { RunTimeline } from "./ActionsRunTimeline";
import { ProposeFixDialog } from "./ActionsProposeDialog";
import { ActionsSettingsPanel } from "./ActionsSettings";

const SETTINGS_ID = "actions-settings";

export function ActionsBanner({
  settings,
  denied,
  admin,
  runs,
}: {
  settings?: ActionSettings;
  denied: boolean;
  admin: boolean;
  runs: ActionRun[];
}) {
  const active = runs.filter((r) => IN_PROGRESS.includes(r.state ?? "approved"));
  const link = admin ? (
    <a className="text-primary underline" href={`#${SETTINGS_ID}`}>
      Open settings
    </a>
  ) : (
    <span className="text-muted-foreground">Only an admin changes these settings.</span>
  );
  let main: React.ReactNode;
  if (settings?.kill_switch) {
    main = (
      <div role="alert" className="flex items-start gap-3 rounded-xl border-2 border-state-over bg-state-over/10 px-4 py-3">
        <OctagonX size={18} aria-hidden className="mt-0.5 text-state-over" />
        <div className="text-sm">
          <p className="font-semibold">Actions are stopped by the kill switch</p>
          <p className="text-muted-foreground">
            The hub's environment blocks every write, whatever the settings say. Runs stop at
            their next step and undo. Only the person who runs the hub can lift it. {link}
          </p>
        </div>
      </div>
    );
  } else if (denied || !settings) {
    main = (
      <div role="status" className="flex items-start gap-3 rounded-xl border border-border bg-[var(--surface-2)] px-4 py-3 text-sm">
        <PowerOff size={18} aria-hidden className="mt-0.5" />
        <p>
          <span className="font-semibold">Actions status: not shown.</span> Settings are visible
          to tenant admins. {link}
        </p>
      </div>
    );
  } else if (settings.tenant_enabled) {
    main = (
      <div role="status" className="flex items-start gap-3 rounded-xl border border-state-auto/50 bg-state-auto/10 px-4 py-3 text-sm">
        <Power size={18} aria-hidden className="mt-0.5" />
        <p>
          <span className="font-semibold">Actions are on for this tenant.</span> Each source
          also needs its own switch and a write credential. {link}
        </p>
      </div>
    );
  } else {
    main = (
      <div role="status" className="flex items-start gap-3 rounded-xl border border-border bg-[var(--surface-2)] px-4 py-3 text-sm">
        <PowerOff size={18} aria-hidden className="mt-0.5" />
        <p>
          <span className="font-semibold">Actions are off.</span> This is the default: the hub
          only reads. {link}
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {main}
      {active.length > 0 ? (
        <div role="status" className="flex items-center gap-3 rounded-xl border border-primary/50 bg-primary/10 px-4 py-3 text-sm">
          <Loader2 size={16} aria-hidden className="animate-spin" />
          <p>
            <span className="font-semibold">
              {active.length} {active.length === 1 ? "run is" : "runs are"} in progress.
            </span>{" "}
            {active.map((r) => `${actionTypeLabel(r.action_type)} (${stateLabel(r.state)})`).join("; ")}
          </p>
        </div>
      ) : null}
    </div>
  );
}

function PendingRow({
  action,
  principal,
  mayDecide,
  provider,
}: {
  action: PendingAction;
  principal?: string;
  mayDecide: boolean;
  provider?: string;
}) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [ack, setAck] = useState(false);
  const { plan, plan_hash } = pendingPlan(action);
  const warning = planWarning(plan);
  const approve = useMutation({
    mutationFn: () => actionsApi.approve(action.id, plan_hash ?? ""),
    onSuccess: async () => {
      toast.success("Approved. The run has started.");
      await qc.invalidateQueries({ queryKey: ["pending-actions"] });
      await qc.invalidateQueries({ queryKey: ["action-runs"] });
    },
  });
  const isProposer = !!principal && principal === action.proposed_by;
  let blocked = "";
  if (isProposer) blocked = "You proposed this, so a second person has to approve it.";
  else if (!mayDecide) blocked = "Your role cannot approve actions that change a resource.";
  return (
    <li className="space-y-3 rounded-xl border border-border p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{actionTypeLabel(action.action_type)}</span>
        {isPreviewProvider(provider) || isPreviewAction(action.action_type, plan?.before?.kind) ? <PreviewBadge /> : null}
        <span className="text-xs text-muted-foreground">
          proposed by {action.proposed_by} on {formatDateTime(action.created_at)}
        </span>
        <div className="ml-auto">
          <Button onClick={() => setOpen((o) => !o)}>
            {open ? "Hide plan" : "Review plan"}
          </Button>
        </div>
      </div>
      {action.rationale ? <p className="text-sm text-muted-foreground">{action.rationale}</p> : null}
      {open ? (
        <div className="space-y-3">
          {plan ? (
            <PlanView plan={plan} planHash={plan_hash} warning={warning} provider={provider} />
          ) : (
            <p className="text-sm">This proposal carries no plan to review.</p>
          )}
          {warning ? (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              <span>I have read the warning and accept it</span>
            </label>
          ) : null}
          {blocked ? <p className="text-sm" role="note">{blocked}</p> : null}
          {approve.error ? (
            <p role="alert" className="text-sm text-state-over">
              {(approve.error as Error).message}
            </p>
          ) : null}
          <Button
            tone="primary"
            disabled={!plan || !plan_hash || !!blocked || (!!warning && !ack) || approve.isPending}
            onClick={() => approve.mutate()}
          >
            Approve this plan
          </Button>
        </div>
      ) : null}
    </li>
  );
}

function RunDetail({ id, provider, onClose }: { id: string; provider?: string; onClose: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["action-run", id],
    queryFn: () => actionsApi.run(id),
    refetchInterval: (query) =>
      IN_PROGRESS.includes(query.state.data?.data?.state ?? "done") ? 3000 : false,
  });
  const undo = useMutation({
    mutationFn: () => actionsApi.undo(id),
    onSuccess: async () => {
      toast.success("Undo proposed; a second person has to approve it");
      await qc.invalidateQueries({ queryKey: ["pending-actions"] });
    },
  });
  const run = q.data?.data;
  return (
    <Panel title="Run timeline" subtitle={id}>
      {q.isLoading ? <p className="text-sm">Loading the run…</p> : null}
      {q.error ? <p role="alert" className="text-sm text-state-over">{(q.error as Error).message}</p> : null}
      {run ? (
        <div className="space-y-4">
          <RunTimeline run={run} provider={provider} />
          {run.can_undo ? (
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                Undo is a new proposal. It needs its own approval
                {run.undoable_until ? ` and must be proposed before ${formatDateTime(run.undoable_until)}` : ""}.
              </p>
              {undo.error ? (
                <p role="alert" className="text-sm text-state-over">{(undo.error as Error).message}</p>
              ) : null}
              {undo.data?.data ? (
                <p role="status" className="text-sm">
                  Undo proposal {undo.data.data.pending_action_id} is waiting for approval. Plan
                  hash <code className="break-all">{undo.data.data.plan_hash}</code>.
                </p>
              ) : null}
              <Button tone="danger" disabled={undo.isPending || !!undo.data} onClick={() => undo.mutate()}>
                Undo
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
      <div className="mt-4">
        <Button onClick={onClose}>Close timeline</Button>
      </div>
    </Panel>
  );
}

export default function Actions() {
  const authz = useAuthz();
  const role = authz.data?.role;
  const admin = canManageUsers(role);
  const [params, setParams] = useSearchParams();
  const [assetInput, setAssetInput] = useState("");
  const [selectedRun, setSelectedRun] = useState<string | null>(null);
  const proposeAsset = params.get("asset") ?? "";

  const settings = useQuery({
    queryKey: ["action-settings"],
    queryFn: actionsApi.settings,
    retry: false,
  });
  const runs = useQuery({
    queryKey: ["action-runs"],
    queryFn: () => actionsApi.runs(),
    retry: false,
    refetchInterval: 10_000,
  });
  const pending = useQuery({
    queryKey: ["pending-actions", "pending"],
    queryFn: () => api.pendingActions("pending"),
    retry: false,
  });

  const providers = useMemo(() => {
    const m = new Map<string, string>();
    settings.data?.data?.sources.forEach((s) => s.provider && m.set(s.source_id, s.provider));
    return m;
  }, [settings.data]);
  const runList = runs.data?.data ?? [];
  const pendingList = (pending.data?.data ?? []).filter((a) => isActingType(a.action_type));
  const denied = (settings.error as { status?: number } | null)?.status === 403;
  const openPropose = (asset: string) => {
    const next = new URLSearchParams(params);
    next.set("asset", asset);
    setParams(next);
  };

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Actions"
        description="Fix a finding in the cloud: read the exact plan, a second person approves it, the hub applies it, checks the result and can undo it."
        actions={<PreviewBadge />}
      />
      <ActionsBanner settings={settings.data?.data} denied={denied} admin={admin} runs={runList} />

      <Panel title="Propose a fix" subtitle="Start from a finding on a key's page, or enter an asset id.">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (assetInput.trim()) openPropose(assetInput.trim());
          }}
        >
          <label className="block text-sm">
            <span className="mb-1 block">Asset id</span>
            <Input value={assetInput} onChange={(e) => setAssetInput(e.target.value)} />
          </label>
          <Button type="submit" disabled={!assetInput.trim()}>
            Find fixes
          </Button>
        </form>
      </Panel>

      <Panel title="Pending proposals" subtitle="Read the plan, then approve it. The approval carries the plan's hash.">
        {pending.isLoading ? <p className="text-sm">Loading…</p> : null}
        {pending.error ? <p role="alert" className="text-sm text-state-over">{(pending.error as Error).message}</p> : null}
        {!pending.isLoading && pendingList.length === 0 ? (
          <p className="text-sm text-muted-foreground">No proposals are waiting.</p>
        ) : null}
        <ul className="space-y-3">
          {pendingList.map((a) => (
            <PendingRow
              key={a.id}
              action={a}
              principal={authz.data?.principal}
              mayDecide={canDecidePendingActions(role)}
              provider={providers.get(pendingPlan(a).plan?.resource?.source_id ?? "")}
            />
          ))}
        </ul>
      </Panel>

      <Panel title="Runs" subtitle="Newest first.">
        {runs.isLoading ? <p className="text-sm">Loading…</p> : null}
        {runs.error ? (
          <StateMessage
            tone="error"
            title="Runs could not be loaded"
            message={(runs.error as Error).message}
          />
        ) : null}
        {!runs.isLoading && !runs.error && runList.length === 0 ? (
          <p className="text-sm text-muted-foreground">No runs yet.</p>
        ) : null}
        {runList.length > 0 ? (
          <table className="w-full text-sm">
            <caption className="sr-only">Action runs</caption>
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th scope="col" className="py-1 pr-4">Action</th>
                <th scope="col" className="py-1 pr-4">Resource</th>
                <th scope="col" className="py-1 pr-4">State</th>
                <th scope="col" className="py-1 pr-4">Started</th>
                <th scope="col" className="py-1"><span className="sr-only">Timeline</span></th>
              </tr>
            </thead>
            <tbody>
              {runList.map((r) => (
                <tr key={r.id} className="border-t border-border">
                  <td className="py-2 pr-4">{actionTypeLabel(r.action_type)}</td>
                  <td className="py-2 pr-4 font-mono text-xs break-all">
                    {r.resource?.kind} {r.resource?.id}{" "}
                    {r.preview || isPreviewProvider(providers.get(r.resource?.source_id ?? ""), r.resource?.kind) ? <PreviewBadge /> : null}
                  </td>
                  <td className="py-2 pr-4">
                    <Badge tone={stateTone(r.state)}>{stateLabel(r.state)}</Badge>
                  </td>
                  <td className="py-2 pr-4">{r.started_at ? formatDateTime(r.started_at) : "—"}</td>
                  <td className="py-2">
                    <Button onClick={() => setSelectedRun(r.id ?? null)} aria-label={`Timeline for ${actionTypeLabel(r.action_type)} ${r.resource?.id ?? ""}`}>
                      Timeline
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </Panel>

      {selectedRun ? (
        <RunDetail
          id={selectedRun}
          provider={providers.get(runList.find((r) => r.id === selectedRun)?.resource?.source_id ?? "")}
          onClose={() => setSelectedRun(null)}
        />
      ) : null}

      {admin ? (
        <div id={SETTINGS_ID}>
          {settings.data?.data ? (
            <ActionsSettingsPanel key={JSON.stringify(settings.data.data)} settings={settings.data.data} />
          ) : settings.error ? (
            <StateMessage tone="error" title="Settings could not be loaded" message={(settings.error as Error).message} />
          ) : null}
        </div>
      ) : null}

      {proposeAsset ? (
        <ProposeFixDialog
          assetId={proposeAsset}
          onClose={() => {
            const next = new URLSearchParams(params);
            next.delete("asset");
            setParams(next);
          }}
        />
      ) : null}
    </div>
  );
}

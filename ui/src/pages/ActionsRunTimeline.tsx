import { CheckCircle2, CircleDashed, XCircle } from "lucide-react";
import { Badge, formatDateTime } from "../components/ui";
import {
  STATE_HELP,
  actionTypeLabel,
  stateLabel,
  stateTone,
  type ActionRun,
  type ActionRunState,
} from "../lib/actionsApi";
import { PlanView } from "./ActionsPlanView";

type Event = { key: string; text: string; ok?: boolean; at?: string };

function events(run: ActionRun): Event[] {
  const out: Event[] = [];
  if (run.created_at) out.push({ key: "approved", text: "Approved", at: run.created_at });
  if (run.started_at) out.push({ key: "started", text: "Started", at: run.started_at });
  (run.steps ?? []).forEach((s, i) =>
    out.push({
      key: `s${i}`,
      text: `Step ${s.n}: ${s.state === "ok" ? "ok" : "failed"}${s.error_class ? ` (${s.error_class})` : ""}`,
      ok: s.state === "ok",
      at: s.at,
    }),
  );
  if (run.verify) {
    const mm = run.verify.mismatches ?? [];
    out.push({
      key: "verify",
      ok: !!run.verify.ok,
      text: run.verify.ok
        ? "Verify: the resource matches the plan"
        : `Verify failed${mm.length ? `: ${mm.join(", ")} differ` : ""}`,
    });
  }
  (run.undo ?? []).forEach((s, i) =>
    out.push({
      key: `u${i}`,
      text: `Undo step ${s.n}: ${s.state === "ok" ? "ok" : "failed"}${s.error_class ? ` (${s.error_class})` : ""}`,
      ok: s.state === "ok",
      at: s.at,
    }),
  );
  if (run.finished_at)
    out.push({
      key: "end",
      text: `Ended: ${stateLabel(run.state)}`,
      at: run.finished_at,
    });
  return out;
}

export function RunTimeline({
  run,
  provider,
}: {
  run: ActionRun;
  provider?: string;
}) {
  const state = run.state as ActionRunState | undefined;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold">{actionTypeLabel(run.action_type)}</span>
        <Badge tone={stateTone(run.state)}>{stateLabel(run.state)}</Badge>
        {state ? (
          <span className="text-xs text-muted-foreground">{STATE_HELP[state]}</span>
        ) : null}
      </div>
      {run.error_class ? (
        <p className="text-sm">
          Error class: <code>{run.error_class}</code>
        </p>
      ) : null}
      <ol aria-label="Run timeline" className="space-y-1.5">
        {events(run).map((e) => (
          <li key={e.key} className="flex items-start gap-2 text-sm">
            {e.ok === undefined ? (
              <CircleDashed size={14} aria-hidden className="mt-0.5 text-muted-foreground" />
            ) : e.ok ? (
              <CheckCircle2 size={14} aria-hidden className="mt-0.5 text-state-auto" />
            ) : (
              <XCircle size={14} aria-hidden className="mt-0.5 text-state-over" />
            )}
            <span>{e.text}</span>
            {e.at ? (
              <span className="text-xs text-muted-foreground">{formatDateTime(e.at)}</span>
            ) : null}
          </li>
        ))}
      </ol>
      {run.plan ? (
        <details>
          <summary className="cursor-pointer text-sm font-medium">Approved plan</summary>
          <div className="mt-3">
            <PlanView plan={run.plan} planHash={run.plan_hash} provider={provider} />
          </div>
        </details>
      ) : null}
    </div>
  );
}

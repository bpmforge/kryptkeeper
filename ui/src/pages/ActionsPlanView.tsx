import { useId } from "react";
import { PreviewBadge } from "../components/CryptoBadges";
import { Badge } from "../components/ui";
import {
  CLASS_LABELS,
  actionTypeLabel,
  isPreviewAction,
  isPreviewProvider,
  planWarning,
  type ActionPlanStep,
  type ActionRunPlan,
} from "../lib/actionsApi";
import { formatDateTime } from "../components/ui";

type Props = {
  plan: ActionRunPlan;
  planHash?: string;
  warning?: string;
  findingCode?: string;
  // Provider of the resource's source, when known; Azure and Google show a
  // Preview badge.
  provider?: string;
};

function Pairs({ data }: { data?: Record<string, string> }) {
  const entries = Object.entries(data ?? {});
  if (entries.length === 0) return null;
  return (
    <span className="font-mono text-xs">
      {entries.map(([k, v]) => `${k}=${v}`).join(", ")}
    </span>
  );
}

function StepList({
  steps,
  label,
}: {
  steps?: ActionPlanStep[];
  label: string;
}) {
  if (!steps?.length) {
    return <p className="text-sm text-muted-foreground">None.</p>;
  }
  return (
    <ol aria-label={label} className="space-y-2">
      {steps.map((s, i) => (
        <li
          key={`${s.n}-${i}`}
          className="rounded-lg border border-border bg-background/40 p-3 text-sm"
        >
          <p className="font-medium">
            <span className="mr-2 text-muted-foreground">Step {s.n}</span>
            <span className="font-mono">{s.call}</span>
            <span className="text-muted-foreground"> on </span>
            <span className="font-mono">{s.target}</span>
          </p>
          {s.params && Object.keys(s.params).length > 0 ? (
            <p className="mt-1 text-xs text-muted-foreground">
              Parameters: <Pairs data={s.params} />
            </p>
          ) : null}
          {s.precondition && Object.keys(s.precondition).length > 0 ? (
            <p className="mt-1 text-xs text-muted-foreground">
              Must hold first: <Pairs data={s.precondition} />
            </p>
          ) : null}
          {s.expect && Object.keys(s.expect).length > 0 ? (
            <p className="mt-1 text-xs text-muted-foreground">
              Expected afterwards: <Pairs data={s.expect} />
            </p>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

// PlanView shows the exact plan an approver approves: what changes (before
// and after), the calls in order, the undo, the class and the plan hash. It
// renders identifiers and short state strings only.
export function PlanView({
  plan,
  planHash,
  warning,
  findingCode,
  provider,
}: Props) {
  const id = useId();
  const warn = warning ?? planWarning(plan);
  const keys = Array.from(
    new Set([...Object.keys(plan.before ?? {}), ...Object.keys(plan.after ?? {})]),
  ).sort();
  const preview =
    isPreviewProvider(provider, plan.resource?.kind) ||
    isPreviewAction(plan.action_type, plan.before?.kind);
  return (
    <section aria-labelledby={`${id}-h`} className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 id={`${id}-h`} className="text-sm font-semibold">
          {actionTypeLabel(plan.action_type)}
        </h3>
        {plan.class ? (
          <Badge tone="info">{CLASS_LABELS[plan.class] ?? `Class ${plan.class}`}</Badge>
        ) : null}
        {preview ? <PreviewBadge /> : null}
        {findingCode ? <Badge>Finding: {findingCode}</Badge> : null}
      </div>

      {warn ? (
        <div
          role="alert"
          className="rounded-xl border border-state-attn/60 bg-state-attn/10 px-4 py-3 text-sm"
        >
          <strong>Warning: </strong>
          {warn.replace(/_/g, " ")}
        </div>
      ) : null}

      <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
        <div>
          <dt className="text-xs text-muted-foreground">Resource</dt>
          <dd className="font-mono break-all">
            {plan.resource?.kind} {plan.resource?.id}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Source</dt>
          <dd className="font-mono break-all">{plan.resource?.source_id ?? "—"}</dd>
        </div>
        {plan.planned_at ? (
          <div>
            <dt className="text-xs text-muted-foreground">Read at</dt>
            <dd>{formatDateTime(plan.planned_at)}</dd>
          </div>
        ) : null}
        {plan.retain_until ? (
          <div>
            <dt className="text-xs text-muted-foreground">Old object kept until</dt>
            <dd>{plan.retain_until}</dd>
          </div>
        ) : null}
        {planHash ? (
          <div className="sm:col-span-2">
            <dt className="text-xs text-muted-foreground">Plan hash (SHA-256)</dt>
            <dd>
              <code className="break-all text-xs" data-testid="plan-hash">
                {planHash}
              </code>
            </dd>
          </div>
        ) : null}
      </dl>

      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Before and after
        </h4>
        {keys.length === 0 ? (
          <p className="text-sm text-muted-foreground">No state recorded.</p>
        ) : (
          <table className="w-full text-sm">
            <caption className="sr-only">State before and after the change</caption>
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th scope="col" className="py-1 pr-4">Setting</th>
                <th scope="col" className="py-1 pr-4">Before</th>
                <th scope="col" className="py-1">After</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => {
                const b = plan.before?.[k];
                const a = plan.after?.[k];
                return (
                  <tr key={k} className="border-t border-border">
                    <th scope="row" className="py-1 pr-4 text-left font-mono font-normal">
                      {k}
                    </th>
                    <td className="py-1 pr-4 font-mono">{b ?? "—"}</td>
                    <td className="py-1 font-mono">
                      {a ?? "—"}
                      {a !== b ? <span className="ml-2 text-xs text-muted-foreground">(changes)</span> : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Calls, in order
        </h4>
        <StepList steps={plan.steps} label="Calls in order" />
      </div>
      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Undo
        </h4>
        <StepList steps={plan.undo} label="Undo calls" />
      </div>
    </section>
  );
}

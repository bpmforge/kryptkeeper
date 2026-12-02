import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Copy } from "lucide-react";
import { api, type PrivilegePlanRecord } from "../lib/api";
import { scrollableProps } from "../lib/scrollable";
import { ACCOUNTS_PATH, classLabel, classTone, formatWhen } from "../lib/access";
import { Badge, Button, Panel, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { CryptoError, PreviewBadge } from "../components/CryptoBadges";

function CopyBlock({ text }: { text: string }) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Command copied");
    } catch {
      toast.error("Could not copy to clipboard");
    }
  };
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-md bg-muted/60 p-2 pr-9 font-mono text-xs">
        <code>{text}</code>
      </pre>
      <button
        type="button"
        onClick={copy}
        aria-label="Copy command"
        className="absolute right-1 top-1 rounded p-1 text-muted-foreground hover:text-foreground focus:outline-none focus:ring-2 focus:ring-ring/60"
      >
        <Copy size={12} aria-hidden="true" />
      </button>
    </div>
  );
}

function PlanView({ record }: { record: PrivilegePlanRecord }) {
  const plan = record.plan;
  const exportAs = (f: "json" | "csv" | "md") =>
    api.privilegePlanExport(record.id, f).catch((e: Error) => toast.error(e.message));
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm text-muted-foreground">Export</span>
        <Button aria-label="Export JSON" onClick={() => void exportAs("json")}>
          JSON
        </Button>
        <Button aria-label="Export CSV" onClick={() => void exportAs("csv")}>
          CSV
        </Button>
        <Button aria-label="Export Markdown" onClick={() => void exportAs("md")}>
          Markdown
        </Button>
        <span className="font-mono text-xs text-muted-foreground">
          sha256 {record.sha256}
        </span>
      </div>
      {!plan ? (
        <p className="text-sm text-muted-foreground">The plan body was not returned.</p>
      ) : (
        <>
          {plan.hosts.length === 0 ? (
            <p className="text-sm text-muted-foreground">The plan covers no host.</p>
          ) : null}
          {plan.hosts.map((h) => (
            <Panel key={h.target_id} title={h.target_name} subtitle={h.platform}>
              <div className="space-y-3 text-sm">
                <p className="flex flex-wrap items-center gap-2">
                  <span>Current</span>
                  <Badge tone={classTone(h.current_class)}>{classLabel(h.current_class)}</Badge>
                  <span>proposed</span>
                  <Badge tone={classTone(h.proposed_class)}>{classLabel(h.proposed_class)}</Badge>
                  {h.proposed_account ? (
                    <span className="text-muted-foreground">as {h.proposed_account}</span>
                  ) : null}
                  {h.not_lab_proven ? <Badge tone="warning">Not lab-proven</Badge> : null}
                </p>
                {h.items.length > 0 ? (
                  <div>
                    <div className="text-xs uppercase tracking-wide text-muted-foreground">
                      Items it must reach
                    </div>
                    <ul className="mt-1 space-y-0.5 text-xs">
                      {h.items.map((i) => (
                        <li key={`${i.type}-${i.id}`}>
                          {i.label}
                          {i.path ? <span className="text-muted-foreground"> · {i.path}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {h.commands.length > 0 ? (
                  <div className="space-y-2">
                    <div className="text-xs uppercase tracking-wide text-muted-foreground">
                      Commands to review and run yourself
                    </div>
                    {h.commands.map((c, i) => (
                      <div key={i}>
                        <p className="mb-1 text-xs text-muted-foreground">{c.purpose}</p>
                        <CopyBlock text={c.text} />
                      </div>
                    ))}
                  </div>
                ) : null}
                {h.removes.length > 0 ? (
                  <div>
                    <div className="text-xs uppercase tracking-wide text-muted-foreground">
                      Removals
                    </div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs">
                      {h.removes.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {h.guidance.length > 0 ? (
                  <div>
                    <div className="text-xs uppercase tracking-wide text-muted-foreground">
                      Guidance
                    </div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs">
                      {h.guidance.map((g) => (
                        <li key={g}>{g}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            </Panel>
          ))}
        </>
      )}
    </div>
  );
}

export default function PrivilegePlan() {
  const qc = useQueryClient();
  const [selected, setSelected] = useState("");
  const list = useQuery({
    queryKey: ["privilege-plans"],
    queryFn: api.privilegePlans,
    retry: false,
  });
  const plans = list.data?.data?.plans ?? [];
  const one = useQuery({
    queryKey: ["privilege-plan", selected],
    queryFn: () => api.privilegePlan(selected),
    enabled: selected !== "",
    retry: false,
  });
  const generate = useMutation({
    mutationFn: api.createPrivilegePlan,
    onSuccess: (res) => {
      toast.success("Privilege plan generated");
      void qc.invalidateQueries({ queryKey: ["privilege-plans"] });
      if (res.data?.id) setSelected(res.data.id);
    },
    onError: (e: Error) => toast.error(e.message),
  });

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Access"
        title="Privilege plan"
        description="A proposal for the least privilege each automation account needs on each host. Each run is stored as an immutable snapshot."
        actions={
          <>
            <PreviewBadge />
            <Button
              tone="primary"
              disabled={generate.isPending}
              onClick={() => generate.mutate()}
            >
              Generate plan
            </Button>
          </>
        }
      />
      <div
        role="note"
        className="rounded-xl border border-state-attn/50 bg-state-attn/10 p-3 text-sm text-foreground"
      >
        Report only: Kryptkeeper 1.5 never applies this plan. Review the commands and run them yourself.
      </div>
      <Link to={ACCOUNTS_PATH} className="inline-block text-sm text-primary hover:underline">
        See the automation accounts
      </Link>

      {list.isLoading ? (
        <StateMessage title="Loading" message="Reading snapshots…" />
      ) : list.error ? (
        <CryptoError error={list.error} onRetry={() => list.refetch()} />
      ) : plans.length === 0 ? (
        <EmptyState
          title="No privilege plan yet"
          description="Generate a plan to see which accounts could do with less privilege, and the commands to get there."
        />
      ) : (
        <Panel title={`Snapshots (${plans.length})`}>
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Privilege plan snapshots</caption>
              <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  {["Created", "By", "Accounts", "Hosts", "Standing super-admin", "Hosts losing root", "SHA-256", ""].map(
                    (c) => (
                      <th key={c || "view"} scope="col" className="pb-2 pr-4">
                        {c}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {plans.map((p) => (
                  <tr key={p.id} className="border-t border-border align-top">
                    <td className="py-2 pr-4">{formatWhen(p.created_at)}</td>
                    <td className="py-2 pr-4">{p.created_by}</td>
                    <td className="py-2 pr-4">{p.summary?.accounts ?? "—"}</td>
                    <td className="py-2 pr-4">{p.summary?.hosts ?? "—"}</td>
                    <td className="py-2 pr-4">{p.summary?.standing_superuser ?? "—"}</td>
                    <td className="py-2 pr-4">{p.summary?.hosts_losing_root ?? "—"}</td>
                    <td className="py-2 pr-4 font-mono text-xs" title={p.sha256}>
                      {p.sha256.slice(0, 12)}
                    </td>
                    <td className="py-2">
                      <Button
                        aria-label={`View plan ${p.id}`}
                        aria-pressed={selected === p.id}
                        onClick={() => setSelected(p.id)}
                      >
                        View
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {selected ? (
        one.isLoading ? (
          <StateMessage title="Loading" message="Reading the plan…" />
        ) : one.error ? (
          <CryptoError error={one.error} onRetry={() => one.refetch()} />
        ) : one.data?.data ? (
          <PlanView record={one.data.data} />
        ) : null
      ) : null}
    </div>
  );
}

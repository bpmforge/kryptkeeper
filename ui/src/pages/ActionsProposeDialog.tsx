import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Badge, Button, Dialog, Select, StateMessage } from "../components/ui";
import {
  ACTING_TYPES,
  WRITE_ACCESS_TEXT,
  actionTypeLabel,
  actionsApi,
  type ActionPlanView,
  type WriteAccessResult,
} from "../lib/actionsApi";
import { PlanView } from "./ActionsPlanView";

function ErrorLine({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="text-sm text-state-over">
      {(error as Error).message}
    </p>
  );
}

function WriteAccess({ result }: { result: WriteAccessResult }) {
  const tone =
    result.state === "matches" ? "success" : result.state === "wider" ? "warning" : "neutral";
  return (
    <div className="space-y-1 text-sm" role="status">
      <Badge tone={tone}>{result.state.replace("_", " ")}</Badge>
      <p>{WRITE_ACCESS_TEXT[result.state]}</p>
      {result.extra?.length ? <p>Extra permissions: {result.extra.join(", ")}</p> : null}
      {result.missing?.length ? <p>Missing permissions: {result.missing.join(", ")}</p> : null}
      {result.reason ? <p className="text-muted-foreground">{result.reason}</p> : null}
    </div>
  );
}

// ProposeFixDialog: dry run, read the exact plan, test write access, then
// propose. Nothing is written by any step here; a proposal is queued for a
// second person.
export function ProposeFixDialog({
  assetId,
  provider,
  onClose,
}: {
  assetId: string;
  provider?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [type, setType] = useState("");
  const [view, setView] = useState<ActionPlanView | null>(null);
  const [access, setAccess] = useState<WriteAccessResult | null>(null);
  const [proposed, setProposed] = useState<string | null>(null);

  const suggestions = useQuery({
    queryKey: ["action-suggestions", assetId],
    queryFn: () => actionsApi.suggestions(assetId),
    retry: false,
  });
  const list = suggestions.data?.data ?? [];
  const chosen = type || list[0]?.type || ACTING_TYPES[0];
  const suggestion = list.find((s) => s.type === chosen);

  const dry = useMutation({
    mutationFn: () => actionsApi.dryRun(assetId, chosen),
    onSuccess: (r) => {
      setView(r.data ?? null);
      setAccess(null);
    },
  });
  const test = useMutation({
    mutationFn: (sourceId: string) => actionsApi.testWriteAccess(sourceId),
    onSuccess: (r) => setAccess(r.data ?? null),
  });
  const propose = useMutation({
    mutationFn: () =>
      actionsApi.propose(assetId, chosen, suggestion?.rationale),
    onSuccess: async (r) => {
      setProposed(r.data?.id ?? "");
      toast.success("Proposal filed for a second person to approve");
      await qc.invalidateQueries({ queryKey: ["pending-actions"] });
    },
  });
  const sourceId = view?.plan.resource?.source_id ?? suggestion?.source_id;

  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title="Propose a fix"
      description="Nothing is changed by this dialog. A proposal waits for a second person to read the same plan and approve it."
      footer={
        <>
          <Button
            tone="primary"
            disabled={!view || !!proposed || propose.isPending}
            onClick={() => propose.mutate()}
          >
            Propose
          </Button>
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm">
          Asset <code className="break-all">{assetId}</code>
        </p>
        {suggestions.error ? <ErrorLine error={suggestions.error} /> : null}
        {list.length > 0 ? (
          <ul className="space-y-1 text-sm" aria-label="Suggested fixes">
            {list.map((s) => (
              <li key={s.type}>
                <strong>{actionTypeLabel(s.type)}</strong>: {s.rationale}
              </li>
            ))}
          </ul>
        ) : null}
        <label className="block text-sm">
          <span className="mb-1 block font-medium">Action</span>
          <Select
            value={chosen}
            onChange={(e) => {
              setType(e.target.value);
              setView(null);
              setAccess(null);
            }}
          >
            {ACTING_TYPES.map((t) => (
              <option key={t} value={t}>
                {actionTypeLabel(t)}
              </option>
            ))}
          </Select>
        </label>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => dry.mutate()} disabled={dry.isPending}>
            {dry.isPending ? "Reading the resource…" : "Dry run"}
          </Button>
          <Button
            onClick={() => sourceId && test.mutate(sourceId)}
            disabled={!sourceId || test.isPending}
          >
            Test write access
          </Button>
        </div>
        <ErrorLine error={dry.error} />
        <ErrorLine error={test.error} />
        {access ? <WriteAccess result={access} /> : null}
        {view ? (
          <PlanView
            plan={view.plan}
            planHash={view.plan_hash}
            warning={view.warning}
            findingCode={view.finding_code}
            provider={provider}
          />
        ) : (
          <p className="text-sm text-muted-foreground">
            Run a dry run to see the exact plan before you propose it.
          </p>
        )}
        <ErrorLine error={propose.error} />
        {proposed !== null ? (
          <StateMessage
            tone="success"
            title="Proposal filed"
            message="It now appears under Pending proposals. The proposer cannot approve it."
          />
        ) : null}
      </div>
    </Dialog>
  );
}

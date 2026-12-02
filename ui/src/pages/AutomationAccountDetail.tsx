import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api } from "../lib/api";
import { canManageUsers, useAuthz } from "../lib/auth";
import { scrollableProps } from "../lib/scrollable";
import {
  ACCOUNTS_PATH,
  bootstrapView,
  classLabel,
  classTone,
  findingLabel,
  formatWhen,
  lastUse,
  secretAge,
} from "../lib/access";
import { Badge, Button, Dialog, Input, Panel, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { CryptoError, PreviewBadge } from "../components/CryptoBadges";

type Action = "mark" | "extend" | "retire" | "confirm" | null;

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 text-sm text-foreground">{children}</dd>
    </div>
  );
}

const validDays = (v: string) => {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 30;
};

function BootstrapControls({ id, state }: { id: string; state?: string }) {
  const qc = useQueryClient();
  const [action, setAction] = useState<Action>(null);
  const [days, setDays] = useState("7");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const close = () => {
    setAction(null);
    setError("");
  };
  const done = (msg: string) => {
    toast.success(msg);
    void qc.invalidateQueries({ queryKey: ["access-account", id] });
    void qc.invalidateQueries({ queryKey: ["access-accounts"] });
    close();
  };
  const run = useMutation({
    mutationFn: () => {
      if (action === "mark" || action === "extend")
        return api.setCredentialBootstrap(id, Number(days));
      if (action === "retire") return api.retireCredentialBootstrap(id);
      return api.confirmCredentialSourceDisabled(id, note.trim());
    },
    onSuccess: () =>
      done(
        action === "mark"
          ? "Marked as bootstrap"
          : action === "extend"
            ? "Bootstrap extended"
            : action === "retire"
              ? "Kryptkeeper's copy removed"
              : "Confirmed disabled at the source",
      ),
    onError: (e: Error) => setError(e.message),
  });

  const active = state === "active";
  const ended = state === "expired" || state === "retired";
  const needsDays = action === "mark" || action === "extend";
  const copy: Record<Exclude<Action, null>, { title: string; text: string; button: string }> = {
    mark: {
      title: "Mark as bootstrap",
      text: "Kryptkeeper will delete its copy of the secret when the expiry passes, and every target using this account will be blocked. Choose 1 to 30 days.",
      button: "Mark as bootstrap",
    },
    extend: {
      title: "Extend the bootstrap",
      text: "The new expiry may not pass 30 days from when the account was first marked. The change is audited.",
      button: "Extend",
    },
    retire: {
      title: "Remove Kryptkeeper's copy now",
      text: "Kryptkeeper overwrites its copy of the secret now and blocks every target that uses this account. This cannot be undone. It does not disable the account at its source.",
      button: "Remove the copy now",
    },
    confirm: {
      title: "Confirm disabled at source",
      text: "Confirm that the account is disabled or its secret rotated at the source. Kryptkeeper cannot check this itself. Who confirmed, and when, is recorded.",
      button: "Confirm disabled",
    },
  };
  const c = action ? copy[action] : null;

  return (
    <Panel title="Bootstrap" subtitle="A broad account used once, then retired. Administrators only.">
      <div className="flex flex-wrap gap-2">
        {!active && !ended ? (
          <Button onClick={() => setAction("mark")}>Mark as bootstrap</Button>
        ) : null}
        {active ? (
          <>
            <Button onClick={() => setAction("extend")}>Extend</Button>
            <Button tone="danger" onClick={() => setAction("retire")}>
              Remove Kryptkeeper&apos;s copy now
            </Button>
          </>
        ) : null}
        {ended ? (
          <Button onClick={() => setAction("confirm")}>Confirm disabled at source</Button>
        ) : null}
      </div>
      <Dialog
        open={action !== null}
        title={c?.title ?? ""}
        description={c?.text}
        onClose={close}
        size="sm"
      >
        <div className="space-y-3">
          {needsDays ? (
            <label className="block space-y-1 text-sm text-foreground">
              <span>Days from now (1 to 30)</span>
              <Input
                aria-label="Days"
                type="number"
                min={1}
                max={30}
                value={days}
                onChange={(e) => setDays(e.target.value)}
              />
            </label>
          ) : null}
          {action === "confirm" ? (
            <label className="block space-y-1 text-sm text-foreground">
              <span>Note (optional, kept in the audit record)</span>
              <Input
                aria-label="Note"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </label>
          ) : null}
          {error ? (
            <p role="alert" className="text-sm text-state-over">
              {error}
            </p>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button tone="secondary" onClick={close}>
              Cancel
            </Button>
            <Button
              tone={action === "retire" ? "danger" : "primary"}
              disabled={run.isPending || (needsDays && !validDays(days))}
              onClick={() => run.mutate()}
            >
              {c?.button}
            </Button>
          </div>
        </div>
      </Dialog>
    </Panel>
  );
}

export default function AutomationAccountDetail() {
  const { id = "" } = useParams();
  const authz = useAuthz();
  const isAdmin = canManageUsers(authz.data?.role, authz.data?.scopes);
  const q = useQuery({
    queryKey: ["access-account", id],
    queryFn: () => api.accessAccount(id),
    retry: false,
  });
  const a = q.data?.data;
  const b = bootstrapView(a?.bootstrap_state, a?.bootstrap_expires_at);
  const notFound = (q.error as { status?: number } | null)?.status === 404;

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Access"
        title={a?.name ?? "Automation account"}
        description="One account Kryptkeeper uses: the hosts and items it reaches, its privilege on each host and any bootstrap countdown. No secret is shown."
        actions={<PreviewBadge />}
      />
      <Link to={ACCOUNTS_PATH} className="inline-block text-sm text-primary hover:underline">
        Back to Automation accounts
      </Link>

      {q.isLoading ? (
        <StateMessage title="Loading" message="Reading the account…" />
      ) : q.error ? (
        notFound ? (
          <StateMessage
            tone="error"
            title="Account not found"
            message="This account is not in your tenant or has been removed."
          />
        ) : (
          <CryptoError error={q.error} onRetry={() => q.refetch()} />
        )
      ) : !a ? null : (
        <>
          <Panel title="Account">
            <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Fact label="Type">{a.type}</Fact>
              <Fact label="Source">{a.source}</Fact>
              <Fact label="Privileged">
                {a.privileged ? (
                  <Badge tone="danger">Yes</Badge>
                ) : (
                  "No"
                )}
                {a.privileged_reason ? (
                  <span className="ml-2 text-xs text-muted-foreground">
                    {a.privileged_reason}
                  </span>
                ) : null}
              </Fact>
              <Fact label="Secret age">
                {secretAge(a.secret_changed_at, a.secret_changed_approx)}
              </Fact>
              <Fact label="Last use">{lastUse(a.last_used_at)}</Fact>
              <Fact label="Items reached">{a.item_count}</Fact>
              <Fact label="Bootstrap">
                {b ? (
                  <Badge tone={b.tone}>{b.label}</Badge>
                ) : (
                  "Not a bootstrap account"
                )}
                {a.bootstrap_expires_at ? (
                  <span className="ml-2 text-xs text-muted-foreground">
                    {formatWhen(a.bootstrap_expires_at)}
                  </span>
                ) : null}
              </Fact>
              <Fact label="Findings">
                {(a.findings ?? []).length === 0 ? (
                  "None"
                ) : (
                  <span className="flex flex-wrap gap-1">
                    {a.findings.map((f) => (
                      <Badge key={f} tone="warning">
                        {findingLabel(f)}
                      </Badge>
                    ))}
                  </span>
                )}
              </Fact>
            </dl>
          </Panel>

          {isAdmin ? (
            <BootstrapControls id={id} state={a.bootstrap_state} />
          ) : null}

          <Panel title={`Hosts (${a.hosts.length})`}>
            {a.hosts.length === 0 ? (
              <p className="text-sm text-muted-foreground">No host uses this account.</p>
            ) : (
              <div className="overflow-x-auto" {...scrollableProps}>
                <table className="w-full text-left text-sm">
                  <caption className="sr-only">Hosts reached by this account</caption>
                  <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                    <tr>
                      {["Host", "Platform", "Privilege class", "Checked", "Items"].map((c) => (
                        <th key={c} scope="col" className="pb-2 pr-4">
                          {c}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {a.hosts.map((h) => (
                      <tr key={h.target_id} className="border-t border-border align-top">
                        <td className="py-2 pr-4 font-medium text-foreground">
                          {h.target_name}
                          <div className="text-xs font-normal text-muted-foreground">
                            {h.host}
                          </div>
                        </td>
                        <td className="py-2 pr-4">{h.platform}</td>
                        <td className="py-2 pr-4">
                          {h.privilege_class ? (
                            <Badge tone={classTone(h.privilege_class)}>
                              {classLabel(h.privilege_class)}
                            </Badge>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="py-2 pr-4">
                          {h.checked_at ? formatWhen(h.checked_at) : "—"}
                        </td>
                        <td className="py-2">
                          {h.items.length === 0 ? (
                            "—"
                          ) : (
                            <ul className="space-y-0.5 text-xs">
                              {h.items.map((i) => (
                                <li key={`${i.type}-${i.id}`}>
                                  {i.label}
                                  <span className="text-muted-foreground"> · {i.type.replace(/_/g, " ")}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel title={`Connectors (${a.connectors.length})`}>
            {a.connectors.length === 0 ? (
              <p className="text-sm text-muted-foreground">No connector uses this account.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {a.connectors.map((c) => (
                  <li key={`${c.kind}-${c.id}`}>
                    {c.name}
                    <span className="text-xs text-muted-foreground">
                      {" "}· {c.kind} · {c.purpose}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {a.crypto_sources.length > 0 ? (
            <Panel title={`Cloud sources (${a.crypto_sources.length})`}>
              <ul className="space-y-1 text-sm">
                {a.crypto_sources.map((s) => (
                  <li key={s.source_id}>
                    {s.name}
                    <span className="text-xs text-muted-foreground">
                      {" "}· {s.provider} · {s.asset_count} assets
                    </span>
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}
        </>
      )}
    </div>
  );
}

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { toast } from "sonner";
import { useAuthz } from "../../lib/auth";
import { errorStatus, formatWhen, relativeTime } from "../../lib/cryptoEstate";
import { scrollableProps } from "../../lib/scrollable";
import { Badge, Button, Dialog, Panel, StateMessage } from "../../components/ui";
import { EmptyState } from "../../components/EmptyState";
import { CryptoError, PreviewBadge } from "../../components/CryptoBadges";
import {
  codeApi,
  type CodeConnection,
  type CodeConnectionTest,
} from "./codeApi";
import {
  NOT_SUPPORTED_STATUS,
  SCHEDULE_LABEL,
  providerLabel,
  jobErrorText,
  toggleRequest,
} from "./connectionForm";
import { ConnectionDialog } from "./ConnectionDialog";
import { JobHistory } from "./JobHistory";
import { shortCommit } from "./codeLinks";

// The hub's write gate is key.manage; the page only hides the controls and
// the hub stays the authority.
function canManageConnections(role?: string, scopes?: string[]) {
  const r = (role ?? "").trim();
  return (
    r === "pki-admin" ||
    r === "bootstrap" ||
    (scopes ?? []).some((s) => s.trim() === "*")
  );
}

export function NotSupported() {
  return (
    <StateMessage
      title="Scheduled code scans are off"
      message="Turn them on by setting code_scan.scheduled.enabled to true in the hub's configuration, then restart the hub: the setting is read once at start-up. Uploads from pipelines keep working either way."
    />
  );
}

function TestResult({ name, t }: { name: string; t: CodeConnectionTest }) {
  return (
    <section
      aria-label={`Test result for ${name}`}
      className="space-y-2 rounded-xl border border-border p-3 text-sm"
    >
      {t.ok ? (
        <p>
          <span className="font-semibold">{name}</span> works.{" "}
          {t.matched ?? 0} repositories match the filters
          {t.capped ? " (more than the repository cap, so only the cap is scanned)" : ""}.
        </p>
      ) : (
        <p role="alert" className="text-state-over">
          <span className="font-semibold">{name}</span> failed:{" "}
          <span className="font-mono">{t.error_class}</span>
          {t.error_class ? `, ${jobErrorText(t.error_class).toLowerCase()}` : ""}.
        </p>
      )}
      {(t.owners ?? []).length > 0 ? (
        <ul className="text-xs text-muted-foreground">
          {(t.owners ?? []).map((o) => (
            <li key={o.owner}>
              {o.owner}: {o.matched ?? 0} of {o.listed ?? 0} match
              {o.error_class ? ` (${o.error_class})` : ""}
            </li>
          ))}
        </ul>
      ) : null}
      {(t.warnings ?? []).map((w) =>
        w.code === "code.connection_token_can_write" ||
        w.code === "code.connection_token_scope_unverified" ? (
          <p
            key={w.code}
            role="alert"
            className="rounded-lg border border-state-attn/50 bg-state-attn/10 p-2 text-xs text-foreground"
          >
            <span className="font-mono">{w.code}</span>:{" "}
            {w.code === "code.connection_token_scope_unverified"
              ? "The provider does not report this token's scope, so it could not be checked. Use a read-only token."
              : "This token can write to repositories. The hub only reads. Replace it with a read-only token."}
          </p>
        ) : null,
      )}
    </section>
  );
}

function MatchedRepositories({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["code-connection", id],
    queryFn: () => codeApi.connection(id),
    retry: false,
  });
  const repos = q.data?.data?.repositories ?? [];
  return (
    <Panel title={`Matched repositories${q.data?.data?.name ? `: ${q.data.data.name}` : ""}`}>
      {q.isLoading ? (
        <StateMessage title="Loading" message="Fetching repositories…" />
      ) : q.error ? (
        <CryptoError error={q.error} onRetry={() => q.refetch()} />
      ) : repos.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No repository matched yet. Run Test, or wait for the next listing.
        </p>
      ) : (
        <div className="overflow-x-auto" {...scrollableProps}>
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Matched repositories</caption>
            <thead className="text-xs uppercase tracking-wide text-muted-foreground">
              <tr>
                {["Repository", "Branch", "Last scheduled scan", "Status"].map((c) => (
                  <th key={c} scope="col" className="pb-2 pr-4">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {repos.map((r) => (
                <tr key={r.repository} className="border-t border-border align-top">
                  <td className="py-2 pr-4 font-medium">{r.repository}</td>
                  <td className="py-2 pr-4">{r.default_branch}</td>
                  <td className="py-2 pr-4">
                    {r.last_scheduled_at ? (
                      <span title={formatWhen(r.last_scheduled_at)}>
                        {relativeTime(r.last_scheduled_at)}{" "}
                        <span className="font-mono text-xs">
                          {shortCommit(r.last_scheduled_commit)}
                        </span>
                      </span>
                    ) : (
                      "Never"
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    {r.not_visible ? (
                      <Badge tone="warning">Not visible to the token</Badge>
                    ) : (
                      "Listed"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export default function ConnectionsTab() {
  const qc = useQueryClient();
  const authz = useAuthz();
  const canWrite = canManageConnections(authz.data?.role, authz.data?.scopes);
  const [editing, setEditing] = useState<CodeConnection | "new" | null>(null);
  const [removing, setRemoving] = useState<CodeConnection | null>(null);
  const [removeError, setRemoveError] = useState("");
  const [shown, setShown] = useState("");
  const [tests, setTests] = useState<Record<string, CodeConnectionTest>>({});

  const list = useQuery({
    queryKey: ["code-connections"],
    queryFn: () => codeApi.connections(),
    retry: false,
  });
  const conns = useMemo(() => list.data?.data ?? [], [list.data]);
  const names = useMemo(
    () => Object.fromEntries(conns.map((c) => [c.id ?? "", c.name ?? ""])),
    [conns],
  );
  const off = errorStatus(list.error) === NOT_SUPPORTED_STATUS;

  const test = useMutation({
    mutationFn: (c: CodeConnection) => codeApi.testConnection(c.id ?? ""),
    onSuccess: (res, c) => {
      if (res.data) setTests((p) => ({ ...p, [c.id ?? ""]: res.data! }));
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const scan = useMutation({
    mutationFn: (c: CodeConnection) => codeApi.scanConnection(c.id ?? ""),
    onSuccess: (res, c) => {
      toast.success(`${c.name}: ${res.data?.queued ?? 0} scans queued`);
      void qc.invalidateQueries({ queryKey: ["code-jobs"] });
    },
    onError: (e: Error & { status?: number }) =>
      toast.error(
        e.status === NOT_SUPPORTED_STATUS
          ? "The scheduler is not running. Check code_scan.scheduled.enabled and restart the hub."
          : e.message,
      ),
  });

  const toggle = useMutation({
    mutationFn: (c: CodeConnection) =>
      codeApi.updateConnection(c.id ?? "", toggleRequest(c, !c.enabled)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["code-connections"] }),
    onError: (e: Error) => toast.error(e.message),
  });

  const remove = useMutation({
    mutationFn: (c: CodeConnection) => codeApi.deleteConnection(c.id ?? ""),
    onSuccess: (_r, c) => {
      toast.success("Connection removed");
      setRemoving(null);
      if (shown === c.id) setShown("");
      void qc.invalidateQueries({ queryKey: ["code-connections"] });
      void qc.invalidateQueries({ queryKey: ["code-jobs"] });
      void qc.invalidateQueries({ queryKey: ["code-repositories"] });
    },
    onError: (e: Error) => setRemoveError(e.message),
  });

  const header = (
    <div className="flex flex-wrap items-center gap-2">
      <PreviewBadge />
      <p className="text-sm text-muted-foreground">
        Scheduled scans: the hub lists your repositories and scans each new
        commit. Source text is never stored.
      </p>
      {canWrite && !off ? (
        <Button tone="primary" onClick={() => setEditing("new")}>
          <Plus size={13} aria-hidden="true" />
          Add connection
        </Button>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-6 pt-4">
      {header}
      {list.isLoading ? (
        <StateMessage title="Loading" message="Fetching connections…" />
      ) : off ? (
        <NotSupported />
      ) : list.error ? (
        <CryptoError error={list.error} onRetry={() => list.refetch()} />
      ) : conns.length === 0 ? (
        <EmptyState
          title="Connect GitHub, GitLab or Gitea"
          description="A connection lets the hub scan repositories on a schedule with a read-only token, with no pipeline changes."
          actionLabel={canWrite ? "Add connection" : undefined}
          onAction={canWrite ? () => setEditing("new") : undefined}
        />
      ) : (
        <Panel title="Connections">
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Git connections</caption>
              <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  {["Name", "Provider", "Owners", "Schedule", "Repositories", "Last listing", "Actions"].map(
                    (c) => (
                      <th key={c} scope="col" className="pb-2 pr-4">
                        {c}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {conns.map((c) => (
                  <tr key={c.id} className="border-t border-border align-top">
                    <td className="py-2 pr-4 font-medium">
                      {c.name}
                      {c.enabled === false ? (
                        <div>
                          <Badge>Disabled</Badge>
                        </div>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4">
                      {providerLabel(c.provider)}
                      {c.base_url ? (
                        <div className="text-xs text-muted-foreground">{c.base_url}</div>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4 text-xs">{(c.owners ?? []).join(", ")}</td>
                    <td className="py-2 pr-4">
                      {SCHEDULE_LABEL[c.schedule ?? ""] ?? c.schedule}
                      {c.schedule && c.schedule !== "off"
                        ? ` at ${String(c.schedule_hour ?? 0).padStart(2, "0")}:00`
                        : ""}
                    </td>
                    <td className="py-2 pr-4">
                      {c.repository_count ?? 0}
                      {(c.not_visible_count ?? 0) > 0 ? (
                        <div className="text-xs text-muted-foreground">
                          {c.not_visible_count} not visible
                        </div>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4">
                      <span title={formatWhen(c.last_listing_at)}>
                        {relativeTime(c.last_listing_at)}
                      </span>
                      {c.last_listing_error_class ? (
                        <div className="text-xs">
                          <span className="font-mono">{c.last_listing_error_class}</span>
                        </div>
                      ) : null}
                    </td>
                    <td className="py-2">
                      <div className="flex flex-wrap gap-2">
                        <Button
                          aria-label={`Show repositories of ${c.name}`}
                          onClick={() => setShown(shown === c.id ? "" : (c.id ?? ""))}
                        >
                          Repositories
                        </Button>
                        {canWrite ? (
                          <>
                            <Button
                              aria-label={`Test ${c.name}`}
                              disabled={test.isPending}
                              onClick={() => test.mutate(c)}
                            >
                              Test
                            </Button>
                            <Button
                              aria-label={`Scan ${c.name} now`}
                              disabled={scan.isPending}
                              onClick={() => scan.mutate(c)}
                            >
                              Scan now
                            </Button>
                            <Button
                              aria-label={`Edit ${c.name}`}
                              onClick={() => setEditing(c)}
                            >
                              Edit
                            </Button>
                            <Button
                              aria-label={`${c.enabled === false ? "Enable" : "Disable"} ${c.name}`}
                              disabled={toggle.isPending}
                              onClick={() => toggle.mutate(c)}
                            >
                              {c.enabled === false ? "Enable" : "Disable"}
                            </Button>
                            <Button
                              tone="danger"
                              aria-label={`Remove ${c.name}`}
                              onClick={() => {
                                setRemoveError("");
                                setRemoving(c);
                              }}
                            >
                              Remove
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {conns
        .filter((c) => tests[c.id ?? ""])
        .map((c) => (
          <TestResult key={c.id} name={c.name ?? ""} t={tests[c.id ?? ""]} />
        ))}

      {shown ? <MatchedRepositories id={shown} /> : null}

      {!off && !list.error && !list.isLoading ? (
        <JobHistory connectionNames={names} />
      ) : null}

      {editing ? (
        <ConnectionDialog
          connection={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
        />
      ) : null}

      <Dialog
        open={removing !== null}
        title="Remove connection"
        description={
          removing
            ? `Remove ${removing.name}? Its repository links, job history and stored token are deleted. Findings already in the inventory stay. This cannot be undone.`
            : undefined
        }
        onClose={() => setRemoving(null)}
        size="sm"
      >
        {removeError ? (
          <p role="alert" className="mb-3 text-sm text-state-over">
            {removeError}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button tone="secondary" onClick={() => setRemoving(null)}>
            Cancel
          </Button>
          <Button
            tone="danger"
            disabled={remove.isPending}
            onClick={() => removing && remove.mutate(removing)}
          >
            Remove connection
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

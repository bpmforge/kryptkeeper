import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { scrollableProps } from "../lib/scrollable";
import {
  PRIVILEGE_PLAN_PATH,
  accountPath,
  bootstrapView,
  classLabel,
  classTone,
  findingLabel,
  lastUse,
  secretAge,
} from "../lib/access";
import { Badge, Panel, Select, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { CryptoError, PreviewBadge } from "../components/CryptoBadges";

export default function AutomationAccounts() {
  const [finding, setFinding] = useState("");
  const q = useQuery({
    queryKey: ["access-accounts"],
    queryFn: api.accessAccounts,
    retry: false,
  });
  const accounts = useMemo(() => q.data?.data?.accounts ?? [], [q.data]);
  const codes = useMemo(
    () => [...new Set(accounts.flatMap((a) => a.findings ?? []))].sort(),
    [accounts],
  );
  const rows = finding
    ? accounts.filter((a) => (a.findings ?? []).includes(finding))
    : accounts;

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Access"
        title="Automation accounts"
        description="The accounts Kryptkeeper uses to reach hosts and services, how much each can do, and what it reaches. Metadata only: no secret is shown."
        actions={<PreviewBadge />}
      />
      <Link to={PRIVILEGE_PLAN_PATH} className="inline-block text-sm text-primary hover:underline">
        See the privilege plan
      </Link>

      {q.isLoading ? (
        <StateMessage title="Loading" message="Reading accounts…" />
      ) : q.error ? (
        <CryptoError error={q.error} onRetry={() => q.refetch()} />
      ) : accounts.length === 0 ? (
        <EmptyState
          title="No automation accounts"
          description="Add a credential for a target or a connector and it appears here with what it can reach."
        />
      ) : (
        <Panel title={`Accounts (${rows.length})`}>
          <label className="mb-3 flex max-w-xs flex-col gap-1 text-sm text-foreground">
            <span>Finding</span>
            <Select
              aria-label="Filter by finding"
              value={finding}
              onChange={(e) => setFinding(e.target.value)}
            >
              <option value="">All accounts</option>
              {codes.map((c) => (
                <option key={c} value={c}>
                  {findingLabel(c)}
                </option>
              ))}
            </Select>
          </label>
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Automation accounts</caption>
              <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  {[
                    "Account",
                    "Type",
                    "Source",
                    "Privilege",
                    "Hosts",
                    "Items",
                    "Secret age",
                    "Last use",
                    "Findings",
                  ].map((c) => (
                    <th key={c} scope="col" className="pb-2 pr-4">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => {
                  const b = bootstrapView(a.bootstrap_state, a.bootstrap_expires_at);
                  return (
                    <tr key={a.credential_id} className="border-t border-border align-top">
                      <td className="py-2 pr-4 font-medium">
                        <Link
                          to={accountPath(a.credential_id)}
                          className="text-primary hover:underline"
                        >
                          {a.name}
                        </Link>
                        {b ? (
                          <div className="mt-1">
                            <Badge tone={b.tone}>{b.label}</Badge>
                          </div>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4">{a.type}</td>
                      <td className="py-2 pr-4">{a.source}</td>
                      <td className="py-2 pr-4">
                        {a.top_privilege_class ? (
                          <Badge tone={classTone(a.top_privilege_class)}>
                            {classLabel(a.top_privilege_class)}
                          </Badge>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="py-2 pr-4">{a.host_count}</td>
                      <td className="py-2 pr-4">{a.item_count}</td>
                      <td className="py-2 pr-4">
                        {secretAge(a.secret_changed_at, a.secret_changed_approx)}
                      </td>
                      <td className="py-2 pr-4">{lastUse(a.last_used_at)}</td>
                      <td className="py-2">
                        {(a.findings ?? []).length === 0 ? (
                          <span className="text-muted-foreground">None</span>
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {a.findings.map((f) => (
                              <Badge key={f} tone="warning">
                                {findingLabel(f)}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}

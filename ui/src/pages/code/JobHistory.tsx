import { useQuery } from "@tanstack/react-query";
import { formatWhen, relativeTime } from "../../lib/cryptoEstate";
import { scrollableProps } from "../../lib/scrollable";
import { Badge, Panel, StateMessage } from "../../components/ui";
import { CryptoError } from "../../components/CryptoBadges";
import { codeApi, type CodeScanJob } from "./codeApi";
import { jobErrorText } from "./connectionForm";
import { shortCommit } from "./codeLinks";

const STATUS_TONE: Record<string, "neutral" | "warning" | "danger" | "success" | "info"> = {
  queued: "neutral",
  running: "info",
  ok: "success",
  unchanged: "neutral",
  partial: "warning",
  failed: "danger",
};

const skipped = (j: CodeScanJob) =>
  (j.skipped_links ?? 0) +
  (j.skipped_special ?? 0) +
  (j.skipped_large ?? 0);

export function JobHistory({ connectionNames }: { connectionNames: Record<string, string> }) {
  const q = useQuery({
    queryKey: ["code-jobs"],
    queryFn: () => codeApi.jobs(),
    retry: false,
  });
  const jobs = q.data?.data?.jobs ?? [];
  const failures = (q.data?.data?.failures_by_class ?? []).filter(
    (f) => (f.count ?? 0) > 0,
  );

  return (
    <Panel title="Job history">
      {q.isLoading ? (
        <StateMessage title="Loading" message="Fetching jobs…" />
      ) : q.error ? (
        <CryptoError error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <div className="space-y-4">
          {failures.length > 0 ? (
            <section aria-label="Failures by class">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Failures by class, last 90 days
              </h3>
              <ul className="mt-1 flex flex-wrap gap-2">
                {failures.map((f) => (
                  <li key={f.error_class}>
                    <Badge tone="danger">
                      {f.error_class}: {f.count}
                    </Badge>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          {jobs.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No scheduled scan has run yet.
            </p>
          ) : (
            <div className="overflow-x-auto" {...scrollableProps}>
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Scheduled scan jobs</caption>
                <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                  <tr>
                    {[
                      "Repository",
                      "Connection",
                      "Status",
                      "Commit",
                      "Files",
                      "Skipped",
                      "Findings",
                      "Queued",
                    ].map((c) => (
                      <th key={c} scope="col" className="pb-2 pr-4">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((j) => (
                    <tr key={j.id} className="border-t border-border align-top">
                      <td className="py-2 pr-4 font-medium">
                        {j.repository || (
                          <span className="font-normal text-muted-foreground">
                            Whole connection (listing)
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-4">
                        {connectionNames[j.connection_id ?? ""] ?? ""}
                      </td>
                      <td className="py-2 pr-4">
                        <Badge tone={STATUS_TONE[j.status ?? ""] ?? "neutral"}>
                          {j.status}
                        </Badge>
                        {j.error_class ? (
                          <div className="mt-1 max-w-xs text-xs">
                            <span className="font-mono">{j.error_class}</span>
                            {": "}
                            {jobErrorText(j.error_class)}
                          </div>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4 font-mono text-xs">
                        {shortCommit(j.commit)}
                      </td>
                      <td className="py-2 pr-4">{j.files ?? 0}</td>
                      <td className="py-2 pr-4">{skipped(j)}</td>
                      <td className="py-2 pr-4">{j.findings ?? 0}</td>
                      <td className="py-2 pr-4">
                        <span title={formatWhen(j.queued_at)}>
                          {relativeTime(j.queued_at)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

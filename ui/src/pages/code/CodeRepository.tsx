import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import type { CryptoAsset } from "../../lib/api";
import { formatWhen, relativeTime } from "../../lib/cryptoEstate";
import { scrollableProps } from "../../lib/scrollable";
import { Badge, Panel, StateMessage } from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import {
  CryptoError,
  SeverityBadge,
} from "../../components/CryptoBadges";
import {
  FINDINGS_LIMIT,
  codeApi,
  type CodeRepositoryInfo,
  type CodeScanInfo,
} from "./codeApi";
import { blobLink, shortCommit } from "./codeLinks";
import { SeverityChips } from "./SeverityChips";
import { ScanMode } from "./ScanMode";

const attr = (a: CryptoAsset, k: string): unknown => a.attributes?.[k];
const attrStr = (a: CryptoAsset, k: string) => {
  const v = attr(a, k);
  return typeof v === "string" ? v : "";
};
const SEV_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function matchedCertificates(assets: CryptoAsset[]): string[] {
  const ids = new Set<string>();
  for (const a of assets) {
    const m = attr(a, "matched_certificate_ids");
    if (Array.isArray(m))
      for (const id of m) if (typeof id === "string" && id) ids.add(id);
  }
  return [...ids];
}

function Location({
  a,
  repo,
}: {
  a: CryptoAsset;
  repo?: CodeRepositoryInfo;
}) {
  const path = attrStr(a, "path");
  const rawLine = attr(a, "line");
  const line = typeof rawLine === "number" ? rawLine : undefined;
  const text = line ? `${path}:${line}` : path || (a.name ?? "");
  const href = blobLink(repo?.web_base, attrStr(a, "commit"), path, line);
  return href ? (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="break-all font-mono text-xs text-primary hover:underline"
    >
      {text}
    </a>
  ) : (
    <span className="break-all font-mono text-xs">{text}</span>
  );
}

function ScanList({
  title,
  scans,
  empty,
}: {
  title: string;
  scans: CodeScanInfo[];
  empty: string;
}) {
  return (
    <Panel title={title}>
      {scans.length === 0 ? (
        <p className="text-sm text-muted-foreground">{empty}</p>
      ) : (
        <ul className="space-y-2" aria-label={title}>
          {scans.map((s) => (
            <li
              key={s.id}
              className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm"
            >
              <span title={formatWhen(s.created_at)}>
                {relativeTime(s.created_at)}
              </span>
              <span className="font-mono text-xs">{shortCommit(s.commit)}</span>
              <span>{s.ref}</span>
              <span className="text-xs text-muted-foreground">
                {s.findings_total ?? 0} findings, {s.findings_new ?? 0} new
              </span>
              {s.partial ? <Badge>Partial</Badge> : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

export default function CodeRepository() {
  const { id = "" } = useParams();
  const repoQ = useQuery({
    queryKey: ["code-repository", id],
    queryFn: () => codeApi.repository(id),
    retry: false,
  });
  const findQ = useQuery({
    queryKey: ["code-findings", id],
    queryFn: () => codeApi.findings(id),
    retry: false,
  });
  const scanQ = useQuery({
    queryKey: ["code-scans", id],
    queryFn: () => codeApi.scans(id),
    retry: false,
  });

  const repo = repoQ.data?.data;
  const page = findQ.data?.data;
  const findings = [...(page?.assets ?? [])].sort(
    (x, y) =>
      (SEV_RANK[attrStr(x, "severity")] ?? 9) -
      (SEV_RANK[attrStr(y, "severity")] ?? 9),
  );
  const certs = matchedCertificates(findings);
  const scans = scanQ.data?.data ?? [];
  const last = repo?.last_scan;

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate · Code"
        title={repo?.repository ?? "Repository"}
        description={
          last
            ? `Last scan ${relativeTime(last.created_at)} at ${shortCommit(last.commit)} on ${last.ref}.`
            : "No scan has been uploaded for this repository yet."
        }
      />
      <Link to="/code" className="text-sm text-primary hover:underline">
        All repositories
      </Link>

      {repoQ.isLoading ? (
        <StateMessage title="Loading" message="Fetching repository…" />
      ) : repoQ.error ? (
        <CryptoError error={repoQ.error} onRetry={() => repoQ.refetch()} />
      ) : (
        <>
          {certs.length > 0 ? (
            <div
              role="alert"
              className="rounded-xl border border-state-over/50 bg-state-over/10 p-4 text-sm text-foreground"
            >
              <p className="font-semibold">
                A private key committed in this repository matches a live
                certificate
              </p>
              <ul className="mt-1 space-y-0.5">
                {certs.map((c) => (
                  <li key={c}>
                    <Link
                      to={`/certificates/${encodeURIComponent(c)}`}
                      className="break-all font-mono text-xs text-primary hover:underline"
                    >
                      {c}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {repo?.scan_mode ? (
            <Panel title="Scan mode">
              <ScanMode r={repo} />
              {repo.connection_id ? (
                <p className="mt-2 text-xs text-muted-foreground">
                  Scanned on a schedule by a Git connection (Code, Connections).
                </p>
              ) : null}
            </Panel>
          ) : null}

          <Panel title="Findings">
            <div className="mb-3 text-sm">
              <SeverityChips counts={repo?.counts} />
            </div>
            {findQ.isLoading ? (
              <StateMessage title="Loading" message="Fetching findings…" />
            ) : findQ.error ? (
              <CryptoError error={findQ.error} onRetry={() => findQ.refetch()} />
            ) : findings.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No findings in the last default-branch scan.
              </p>
            ) : (
              <>
                <div className="overflow-x-auto" {...scrollableProps}>
                  <table className="w-full text-left text-sm">
                    <caption className="sr-only">Code findings</caption>
                    <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                      <tr>
                        {["Severity", "Rule", "Finding", "Location"].map((c) => (
                          <th key={c} scope="col" className="pb-2 pr-4">
                            {c}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map((a) => (
                        <tr
                          key={a.id}
                          className="border-t border-border align-top"
                        >
                          <td className="py-2 pr-4">
                            <SeverityBadge value={attrStr(a, "severity")} />
                          </td>
                          <td className="py-2 pr-4 font-mono text-xs">
                            {attrStr(a, "finding_code")}
                            {attrStr(a, "rule_id") ? (
                              <div className="text-muted-foreground">
                                {attrStr(a, "rule_id")}
                              </div>
                            ) : null}
                          </td>
                          <td className="py-2 pr-4">
                            {[a.subtype, a.algorithm].filter(Boolean).join(" · ") ||
                              a.name}
                          </td>
                          <td className="py-2 pr-4">
                            <Location a={a} repo={repo} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {page?.next_cursor ? (
                  <p className="mt-2 text-xs text-muted-foreground">
                    Showing the first {FINDINGS_LIMIT} findings.
                  </p>
                ) : null}
              </>
            )}
          </Panel>

          {scanQ.error ? (
            <CryptoError error={scanQ.error} onRetry={() => scanQ.refetch()} />
          ) : (
            <div className="grid gap-6 md:grid-cols-2">
              <ScanList
                title="Default-branch scans"
                scans={scans.filter((s) => s.default_branch)}
                empty="No default-branch scans."
              />
              <ScanList
                title="Other refs"
                scans={scans.filter((s) => !s.default_branch)}
                empty="No scans of other refs."
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}

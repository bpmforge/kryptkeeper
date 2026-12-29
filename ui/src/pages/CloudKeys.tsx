import { Fragment, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, RefreshCw } from "lucide-react";
import { api, type CryptoAsset, type SshKey } from "../lib/api";
import { scrollableProps } from "../lib/scrollable";
import { useDebouncedValue } from "../lib/useDebouncedValue";
import {
  CUSTODY_LABELS,
  CRYPTO_SOURCES_PATH,
  assetProvider,
  errorClassText,
  keyPath,
  providerLabel,
  rotationLabel,
  rotationTone,
  severityLabel,
  severityRank,
  severityTone,
  sourceStatus,
  stateLabel,
  stateTone,
  strengthLabel,
} from "../lib/cryptoEstate";
import {
  Badge,
  Button,
  Input,
  MetricCard,
  Panel,
  Select,
  StateMessage,
} from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import {
  CryptoError,
  CustodyBadge,
  FindingsCell,
  NativeId,
  PreviewBadge,
  QuantumBadge,
} from "../components/CryptoBadges";

type SortKey =
  | "name"
  | "provider"
  | "algorithm"
  | "strength"
  | "custody"
  | "rotation"
  | "state"
  | "quantum"
  | "findings";

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "name", label: "Key" },
  { key: "provider", label: "Provider / account / region" },
  { key: "algorithm", label: "Algorithm" },
  { key: "strength", label: "Strength" },
  { key: "custody", label: "Custody" },
  { key: "rotation", label: "Rotation" },
  { key: "state", label: "State" },
  { key: "quantum", label: "Quantum" },
  { key: "findings", label: "Findings" },
];

const QUANTUM_ORDER: Record<string, number> = {
  quantum_safe: 0,
  quantum_weakened: 1,
  vulnerable: 2,
  unknown: 3,
};

function sortValue(
  a: CryptoAsset,
  key: SortKey,
  providers: Map<string, string>,
): string | number {
  switch (key) {
    case "name":
      return (a.name ?? "").toLowerCase();
    case "provider":
      return `${providers.get(a.id ?? "") ?? ""}${a.account ?? ""}${a.region ?? ""}`;
    case "algorithm":
      return a.algorithm ?? "";
    case "strength":
      return a.strength_bits ?? 0;
    case "custody":
      return a.custody ?? "";
    case "rotation":
      return a.rotation_enabled === null || a.rotation_enabled === undefined
        ? -1
        : Number(a.rotation_enabled);
    case "state":
      return a.state ?? "";
    case "quantum":
      return QUANTUM_ORDER[a.pqc_readiness ?? "unknown"] ?? 3;
    case "findings":
      return severityRank(a.top_severity) * 1000 + (a.finding_count ?? 0);
  }
}

const SSH_LABELS: Record<string, string> = {
  "ssh-host": "SSH host key",
  "ssh-user": "SSH user key",
};

function SshKeys() {
  const {
    data,
    isLoading,
    error,
    hasNextPage,
    fetchNextPage,
    isFetchingNextPage,
  } = useInfiniteQuery({
    queryKey: ["ssh-key-inventory"],
    queryFn: ({ pageParam }) =>
      api.sshKeyInventory({ cursor: pageParam || undefined, limit: 100 }),
    initialPageParam: "",
    getNextPageParam: (last) => last.data?.next_cursor || undefined,
    staleTime: 60_000,
    retry: false,
  });
  const keys = useMemo<SshKey[]>(
    () => data?.pages.flatMap((p) => p.data?.keys ?? []) ?? [],
    [data],
  );
  return (
    <Panel
      title="SSH keys"
      subtitle="Host and user keys from SSH discovery. These are not cloud keys."
    >
      {isLoading ? (
        <p className="text-sm text-muted-foreground">Loading SSH keys…</p>
      ) : error ? (
        <CryptoError error={error} />
      ) : keys.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No SSH keys have been discovered.
        </p>
      ) : (
        <div className="overflow-x-auto" {...scrollableProps}>
          <table className="w-full text-sm">
            <caption className="sr-only">SSH keys</caption>
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
                {[
                  "Provider",
                  "Location",
                  "Key",
                  "Algorithm",
                  "Usage",
                  "State",
                  "Rotation",
                  "Created",
                  "PQC readiness",
                ].map((c) => (
                  <th key={c} scope="col" className="py-2 pr-4">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr
                  key={`${k.provider}|${k.location}|${k.key_id}`}
                  className="border-b border-border"
                >
                  <td className="py-2 pr-4">
                    {SSH_LABELS[k.provider ?? ""] ?? k.provider}
                  </td>
                  <td className="py-2 pr-4">{k.location || "—"}</td>
                  <td className="py-2 pr-4">
                    <NativeId value={k.key_id} />
                  </td>
                  <td className="py-2 pr-4">{k.algorithm || "—"}</td>
                  <td className="py-2 pr-4">{k.usage || "—"}</td>
                  <td className="py-2 pr-4">
                    {k.state ? (
                      <Badge tone={stateTone(k.state)}>{k.state}</Badge>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    <Badge tone={k.rotation_enabled ? "success" : "warning"}>
                      {k.rotation_enabled ? "Enabled" : "Not enabled"}
                    </Badge>
                  </td>
                  <td className="py-2 pr-4">
                    {k.created_at && !Number.isNaN(Date.parse(k.created_at))
                      ? new Date(k.created_at).toLocaleDateString()
                      : k.created_at || "—"}
                  </td>
                  <td className="py-2 pr-4">
                    <Badge
                      tone={
                        k.pqc_readiness === "quantum_safe"
                          ? "success"
                          : k.pqc_readiness === "vulnerable"
                            ? "danger"
                            : "neutral"
                      }
                    >
                      {k.pqc_readiness === "quantum_safe"
                        ? "Quantum safe"
                        : k.pqc_readiness === "vulnerable"
                          ? "Vulnerable"
                          : "Unknown"}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {hasNextPage ? (
        <div className="mt-3">
          <Button
            onClick={() => void fetchNextPage()}
            disabled={isFetchingNextPage}
          >
            Load more
          </Button>
        </div>
      ) : null}
    </Panel>
  );
}

function KeyRelations({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["crypto-asset", id],
    queryFn: () => api.cryptoAsset(id),
    staleTime: 30_000,
    retry: false,
  });
  if (q.isLoading)
    return <p className="text-sm text-muted-foreground">Loading relations…</p>;
  if (q.error) return <CryptoError error={q.error} />;
  const relations = q.data?.data?.relations ?? [];
  const findings = (q.data?.data?.findings ?? []).filter((f) => !f.suppressed);
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div>
        <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
          Relations ({relations.length})
        </h3>
        {relations.length === 0 ? (
          <p className="mt-1 text-sm text-muted-foreground">
            No relations known.
          </p>
        ) : (
          <ul className="mt-1 space-y-1 text-sm">
            {relations.map((r) => (
              <li key={`${r.direction}|${r.relation}|${r.id}`}>
                <span className="text-xs text-muted-foreground">
                  {RELATION_LABELS[`${r.direction}|${r.relation}`] ??
                    r.relation}
                </span>{" "}
                {r.name || r.id}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
          Findings ({findings.length})
        </h3>
        {findings.length === 0 ? (
          <p className="mt-1 text-sm text-muted-foreground">
            No open findings.
          </p>
        ) : (
          <ul className="mt-1 space-y-1 text-sm">
            {findings.map((f) => (
              <li key={`${f.code}|${f.asset_id}`}>
                <Badge tone={severityTone(f.severity)}>
                  {severityLabel(f.severity)}
                </Badge>{" "}
                {f.message || f.code}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

const RELATION_LABELS: Record<string, string> = {
  "out|protects": "Protects",
  "in|protects": "Protected by",
  "out|wraps": "Wraps",
  "in|wraps": "Wrapped by",
  "out|stored_in": "Stored in",
  "in|stored_in": "Holds",
  "out|used_by": "Used by",
  "in|used_by": "Uses",
  "out|same_key_as": "Same key as",
  "in|same_key_as": "Same key as",
};

export default function CloudKeys() {
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [custody, setCustody] = useState("");
  const [source, setSource] = useState("");
  const [findings, setFindings] = useState("");
  const [state, setState] = useState<"active" | "retired" | "all">("active");
  const [sort, setSort] = useState<{ key: SortKey; dir: "asc" | "desc" }>({
    key: "name",
    dir: "asc",
  });
  const [open, setOpen] = useState<string | null>(null);
  const q = useDebouncedValue(search.trim(), 250);

  const summary = useQuery({
    queryKey: ["crypto-summary"],
    queryFn: api.cryptoSummary,
    staleTime: 30_000,
    retry: false,
  });
  const sourcesQ = useQuery({
    queryKey: ["crypto-sources"],
    queryFn: api.cryptoSources,
    staleTime: 30_000,
    retry: false,
  });
  const sources = useMemo(() => sourcesQ.data?.data ?? [], [sourcesQ.data]);
  const sourceMap = useMemo(
    () => new Map(sources.map((s) => [s.id ?? "", s])),
    [sources],
  );

  const assetsQ = useInfiniteQuery({
    queryKey: ["crypto-assets", "key", { q, custody, source, findings, state }],
    queryFn: ({ pageParam }) =>
      api.cryptoAssets({
        kind: "key",
        q: q || undefined,
        custody: custody || undefined,
        source: source || undefined,
        finding: findings ? "any" : undefined,
        severity: findings && findings !== "any" ? findings : undefined,
        state,
        cursor: pageParam || undefined,
        limit: 100,
      }),
    initialPageParam: "",
    getNextPageParam: (last) => last.data?.next_cursor || undefined,
    staleTime: 30_000,
    retry: false,
  });

  const keys = useMemo(
    () => assetsQ.data?.pages.flatMap((p) => p.data?.assets ?? []) ?? [],
    [assetsQ.data],
  );
  const providers = useMemo(
    () => new Map(keys.map((k) => [k.id ?? "", assetProvider(k, sourceMap)])),
    [keys, sourceMap],
  );
  const rows = useMemo(() => {
    const dir = sort.dir === "asc" ? 1 : -1;
    return [...keys].sort((a, b) => {
      const x = sortValue(a, sort.key, providers);
      const y = sortValue(b, sort.key, providers);
      return dir * (x < y ? -1 : x > y ? 1 : 0);
    });
  }, [keys, sort, providers]);

  const toggleSort = (key: SortKey) =>
    setSort((s) =>
      s.key === key
        ? { key, dir: s.dir === "asc" ? "desc" : "asc" }
        : { key, dir: "asc" },
    );

  const filtered = !!(q || custody || source || findings || state !== "active");
  const sum = summary.data?.data;
  const highOpen =
    (sum?.findings?.by_severity?.critical ?? 0) +
    (sum?.findings?.by_severity?.high ?? 0);
  const failedSources = sources.filter(
    (s) => s.last_status === "failed" || s.last_status === "partial",
  );

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Keys"
        description="Read-only inventory of the encryption keys in your cloud accounts and Vault or OpenBao servers: who holds them, how strong they are, whether they rotate and what they protect. Metadata only; no key material is fetched or shown."
        actions={
          <>
            <PreviewBadge />
            <Button
              tone="secondary"
              onClick={() => {
                void assetsQ.refetch();
                void summary.refetch();
                void sourcesQ.refetch();
              }}
              disabled={assetsQ.isFetching}
            >
              <RefreshCw size={13} aria-hidden="true" />
              Refresh
            </Button>
          </>
        }
      />

      <section
        aria-label="Metrics"
        className="grid grid-cols-2 gap-4 sm:grid-cols-4"
      >
        <MetricCard label="Keys" value={sum?.keys?.total ?? "—"} />
        <MetricCard
          label="Customer managed"
          value={sum?.keys?.by_custody?.customer_managed ?? "—"}
          tone="success"
        />
        <MetricCard
          label="Open high or critical findings"
          value={sum ? highOpen : "—"}
          tone={highOpen > 0 ? "danger" : "neutral"}
        />
        <MetricCard
          label="Sources"
          value={sum?.sources?.total ?? "—"}
          hint={
            sum?.sources && (sum.sources.failed ?? 0) > 0
              ? `${sum.sources.failed} failed`
              : undefined
          }
          onClick={() => navigate(CRYPTO_SOURCES_PATH)}
        />
      </section>

      {sources.length > 0 ? (
        <section aria-label="Source status" className="space-y-2">
          {failedSources.length > 0 ? (
            <StateMessage
              tone="error"
              title="Partial result: some cloud sources had problems"
              message="Keys from those sources may be missing or out of date in the table below."
            />
          ) : null}
          <ul
            className="flex flex-wrap gap-2 text-xs"
            aria-label="Per-source status"
          >
            {sources.map((s) => {
              const st = sourceStatus(s);
              return (
                <li key={s.id}>
                  <Badge tone={st.tone}>
                    {s.name} ({providerLabel(s.provider)}): {st.label}
                    {s.last_error_class
                      ? ` — ${errorClassText(s.last_error_class)}`
                      : ""}
                  </Badge>
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}

      {assetsQ.isLoading ? (
        <StateMessage
          title="Loading"
          message="Reading the stored key inventory…"
        />
      ) : assetsQ.error ? (
        <CryptoError error={assetsQ.error} onRetry={() => assetsQ.refetch()} />
      ) : keys.length === 0 && !filtered ? (
        <EmptyState
          title="No cloud keys yet"
          description="A source is a read-only connection to a cloud account. The hub uses list, describe and get-configuration calls only; it never changes anything. Connect a cloud account and its keys appear here."
          actionLabel="Connect a cloud account"
          onAction={() => navigate(CRYPTO_SOURCES_PATH)}
        />
      ) : (
        <Panel title="Keys">
          <div className="mb-4 flex flex-wrap items-end gap-3">
            <div className="min-w-[12rem] flex-1">
              <label
                htmlFor="ck-search"
                className="mb-1 block text-xs text-muted-foreground"
              >
                Search keys
              </label>
              <Input
                id="ck-search"
                type="search"
                placeholder="Name or identifier…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <div>
              <label
                htmlFor="ck-custody"
                className="mb-1 block text-xs text-muted-foreground"
              >
                Custody
              </label>
              <Select
                id="ck-custody"
                value={custody}
                onChange={(e) => setCustody(e.target.value)}
              >
                <option value="">All custody</option>
                {Object.entries(CUSTODY_LABELS).map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label
                htmlFor="ck-source"
                className="mb-1 block text-xs text-muted-foreground"
              >
                Source
              </label>
              <Select
                id="ck-source"
                value={source}
                onChange={(e) => setSource(e.target.value)}
              >
                <option value="">All sources</option>
                {sources.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label
                htmlFor="ck-findings"
                className="mb-1 block text-xs text-muted-foreground"
              >
                Has findings
              </label>
              <Select
                id="ck-findings"
                value={findings}
                onChange={(e) => setFindings(e.target.value)}
              >
                <option value="">Any (with or without)</option>
                <option value="any">Has any finding</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
            </div>
            <div>
              <label
                htmlFor="ck-state"
                className="mb-1 block text-xs text-muted-foreground"
              >
                State
              </label>
              <Select
                id="ck-state"
                value={state}
                onChange={(e) =>
                  setState(e.target.value as "active" | "retired" | "all")
                }
              >
                <option value="active">Active</option>
                <option value="retired">Retired</option>
                <option value="all">All</option>
              </Select>
            </div>
          </div>

          {rows.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No keys match the current filters.
            </p>
          ) : (
            <div className="overflow-x-auto" {...scrollableProps}>
              <table className="w-full text-sm">
                <caption className="sr-only">Stored cloud keys</caption>
                <thead>
                  <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
                    {COLUMNS.map((c) => (
                      <th
                        key={c.key}
                        scope="col"
                        className="py-2 pr-4"
                        aria-sort={
                          sort.key === c.key
                            ? sort.dir === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <button
                          type="button"
                          onClick={() => toggleSort(c.key)}
                          className="inline-flex items-center gap-1 uppercase tracking-wide hover:text-foreground focus:outline-none focus:ring-2 focus:ring-ring/60"
                        >
                          {c.label}
                          {sort.key === c.key ? (
                            sort.dir === "asc" ? (
                              <ArrowUp size={11} aria-hidden="true" />
                            ) : (
                              <ArrowDown size={11} aria-hidden="true" />
                            )
                          ) : null}
                        </button>
                      </th>
                    ))}
                    <th scope="col" className="py-2 pr-4">
                      Relations
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((k) => (
                    <Fragment key={k.id}>
                      <tr className="border-b border-border align-top">
                        <td className="py-2 pr-4">
                          <Link
                            to={keyPath(k.id ?? "")}
                            className="font-medium text-primary hover:underline"
                          >
                            {k.name || k.native_id || k.id}
                          </Link>
                          <div className="mt-0.5">
                            <NativeId value={k.native_id} />
                          </div>
                        </td>
                        <td className="py-2 pr-4">
                          <div>{providerLabel(providers.get(k.id ?? ""))}</div>
                          <div className="text-xs text-muted-foreground">
                            {[k.account, k.region]
                              .filter(Boolean)
                              .join(" · ") || "—"}
                          </div>
                        </td>
                        <td className="py-2 pr-4">{k.algorithm || "—"}</td>
                        <td className="py-2 pr-4">
                          {strengthLabel(k.strength_bits)}
                        </td>
                        <td className="py-2 pr-4">
                          <CustodyBadge value={k.custody} />
                        </td>
                        <td className="py-2 pr-4">
                          <Badge tone={rotationTone(k)}>
                            {rotationLabel(k)}
                          </Badge>
                        </td>
                        <td className="py-2 pr-4">
                          <Badge tone={stateTone(k.state)}>
                            {stateLabel(k.state)}
                          </Badge>
                        </td>
                        <td className="py-2 pr-4">
                          <QuantumBadge value={k.pqc_readiness} />
                        </td>
                        <td className="py-2 pr-4">
                          <FindingsCell
                            count={k.finding_count}
                            severity={k.top_severity}
                          />
                        </td>
                        <td className="py-2 pr-4">
                          <Button
                            tone="secondary"
                            aria-expanded={open === k.id}
                            aria-label={`${open === k.id ? "Hide" : "Show"} relations and findings for ${k.name || k.native_id || k.id}`}
                            onClick={() =>
                              setOpen(open === k.id ? null : (k.id ?? null))
                            }
                          >
                            {open === k.id ? "Hide" : "Show"}
                          </Button>
                        </td>
                      </tr>
                      {open === k.id ? (
                        <tr className="border-b border-border">
                          <td
                            colSpan={COLUMNS.length + 1}
                            className="py-3 pr-4"
                          >
                            <KeyRelations id={k.id ?? ""} />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span>
              Showing {rows.length} key{rows.length === 1 ? "" : "s"}
            </span>
            {assetsQ.hasNextPage ? (
              <Button
                onClick={() => void assetsQ.fetchNextPage()}
                disabled={assetsQ.isFetchingNextPage}
              >
                Load more
              </Button>
            ) : null}
          </div>
        </Panel>
      )}

      <SshKeys />
    </div>
  );
}

import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import { api, type CryptoAsset } from "../lib/api";
import { scrollableProps } from "../lib/scrollable";
import { useDebouncedValue } from "../lib/useDebouncedValue";
import {
  CRYPTO_SOURCES_PATH,
  CUSTODY_LABELS,
  ENCRYPTION_LABELS,
  assetProvider,
  keyPath,
  providerLabel,
} from "../lib/cryptoEstate";
import {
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
  EncryptionBadge,
  FindingsCell,
  PreviewBadge,
} from "../components/CryptoBadges";

// The protecting key lives in the asset's relations, which the list endpoint
// does not carry. Fetching them for every row would be one call per row, so the
// key is loaded only when a row is expanded (cached per asset by react-query).
function ProtectingKey({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["crypto-asset", id],
    queryFn: () => api.cryptoAsset(id),
    staleTime: 30_000,
    retry: false,
  });
  if (q.isLoading)
    return <span className="text-muted-foreground">Looking up the key…</span>;
  if (q.error) return <CryptoError error={q.error} />;
  const keys = (q.data?.data?.relations ?? []).filter(
    (r) =>
      r.direction === "in" &&
      r.relation === "protects" &&
      r.type === "crypto_asset",
  );
  if (keys.length === 0)
    return (
      <span className="text-muted-foreground">
        No protecting key is recorded for this resource.
      </span>
    );
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {keys.map((k) => (
        <Link
          key={k.id}
          to={keyPath(k.id ?? "")}
          className="font-medium text-primary hover:underline"
        >
          {k.name || k.id}
        </Link>
      ))}
    </span>
  );
}

function Row({
  a,
  provider,
  sourceName,
}: {
  a: CryptoAsset;
  provider: string;
  sourceName: string;
}) {
  const [open, setOpen] = useState(false);
  const id = a.id ?? "";
  return (
    <>
      <tr className="border-b border-border align-top">
        <td className="py-2 pr-4">
          <button
            type="button"
            aria-expanded={open}
            aria-label={`${open ? "Hide" : "Show"} protecting key for ${a.name ?? id}`}
            onClick={() => setOpen((o) => !o)}
            className="inline-flex items-center gap-1 rounded text-left font-medium text-foreground hover:text-primary focus:outline-none focus:ring-2 focus:ring-ring/60"
          >
            {open ? (
              <ChevronDown size={14} aria-hidden="true" />
            ) : (
              <ChevronRight size={14} aria-hidden="true" />
            )}
            {a.name || a.native_id || id}
          </button>
        </td>
        <td className="py-2 pr-4">{a.subtype || "—"}</td>
        <td className="py-2 pr-4">
          <div>{providerLabel(provider)}</div>
          <div className="text-xs text-muted-foreground">
            {[sourceName, a.region].filter(Boolean).join(" · ") || "—"}
          </div>
        </td>
        <td className="py-2 pr-4">
          <EncryptionBadge value={a.encryption} />
        </td>
        <td className="py-2 pr-4">
          <CustodyBadge value={a.custody} />
        </td>
        <td className="py-2 pr-4">
          <FindingsCell count={a.finding_count} severity={a.top_severity} />
        </td>
      </tr>
      {open ? (
        <tr className="border-b border-border bg-[var(--surface-2)]">
          <td colSpan={6} className="px-3 py-2 text-sm">
            <span className="mr-2 text-xs uppercase tracking-wide text-muted-foreground">
              Protecting key
            </span>
            <ProtectingKey id={id} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

export default function DataEncryption() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [kind, setKind] = useState<"protected_resource" | "secret">(
    "protected_resource",
  );
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [encryption, setEncryption] = useState(params.get("encryption") ?? "");
  const [custody, setCustody] = useState(params.get("custody") ?? "");
  const [subtype, setSubtype] = useState("");
  const [source, setSource] = useState("");
  const [findings, setFindings] = useState("");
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
    queryKey: [
      "crypto-assets",
      kind,
      { q, encryption, custody, subtype, source, findings },
    ],
    queryFn: ({ pageParam }) =>
      api.cryptoAssets({
        kind,
        q: q || undefined,
        encryption: encryption || undefined,
        custody: custody || undefined,
        subtype: subtype || undefined,
        source: source || undefined,
        finding: findings ? "any" : undefined,
        severity: findings && findings !== "any" ? findings : undefined,
        cursor: pageParam || undefined,
        limit: 100,
      }),
    initialPageParam: "",
    getNextPageParam: (last) => last.data?.next_cursor || undefined,
    staleTime: 30_000,
    retry: false,
  });
  const rows = useMemo(
    () => assetsQ.data?.pages.flatMap((p) => p.data?.assets ?? []) ?? [],
    [assetsQ.data],
  );

  const res = summary.data?.data?.resources;
  const sum = summary.data?.data;
  const providerManaged =
    (res?.by_custody?.provider_owned ?? 0) +
    (res?.by_custody?.provider_managed ?? 0);
  const subtypes = Object.keys(res?.by_subtype ?? {}).sort();
  const filtered = !!(q || encryption || custody || subtype || source || findings);

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Data Encryption"
        description="Which stored resources and secrets in your cloud accounts are encrypted, and whose key protects them. Read-only; metadata only."
        actions={
          <>
            <PreviewBadge />
            <Button
              onClick={() => {
                void assetsQ.refetch();
                void summary.refetch();
              }}
              disabled={assetsQ.isFetching}
            >
              <RefreshCw size={13} aria-hidden="true" />
              Refresh
            </Button>
          </>
        }
      />

      <section aria-label="Metrics" className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <MetricCard label="Resources" value={sum ? (res?.total ?? 0) : "—"} />
        <MetricCard
          label="Not encrypted"
          value={sum ? (res?.by_encryption?.none ?? 0) : "—"}
          tone={(res?.by_encryption?.none ?? 0) > 0 ? "danger" : "neutral"}
          onClick={() => setEncryption("none")}
        />
        <MetricCard
          label="On provider-owned or managed keys"
          value={sum ? providerManaged : "—"}
          tone={providerManaged > 0 ? "warning" : "neutral"}
        />
        <MetricCard
          label="Customer-managed"
          value={sum ? (res?.by_custody?.customer_managed ?? 0) : "—"}
          tone="success"
        />
      </section>

      {assetsQ.isLoading ? (
        <StateMessage title="Loading" message="Reading the stored inventory…" />
      ) : assetsQ.error ? (
        <CryptoError error={assetsQ.error} onRetry={() => assetsQ.refetch()} />
      ) : rows.length === 0 && !filtered && kind === "protected_resource" ? (
        <EmptyState
          title="No protected resources yet"
          description="Connect a cloud account and the hub lists its buckets, volumes, databases and queues here, with how each is encrypted. Access is read-only."
          actionLabel="Connect a cloud account"
          onAction={() => navigate(CRYPTO_SOURCES_PATH)}
        />
      ) : (
        <Panel title={kind === "secret" ? "Secrets" : "Protected resources"}>
          <div className="mb-4 flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor="de-kind" className="mb-1 block text-xs text-muted-foreground">
                Show
              </label>
              <Select
                id="de-kind"
                value={kind}
                onChange={(e) =>
                  setKind(e.target.value as "protected_resource" | "secret")
                }
              >
                <option value="protected_resource">Protected resources</option>
                <option value="secret">Secrets</option>
              </Select>
            </div>
            <div className="min-w-[12rem] flex-1">
              <label htmlFor="de-search" className="mb-1 block text-xs text-muted-foreground">
                Search
              </label>
              <Input
                id="de-search"
                type="search"
                placeholder="Name or identifier…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="de-encryption" className="mb-1 block text-xs text-muted-foreground">
                Encryption
              </label>
              <Select
                id="de-encryption"
                value={encryption}
                onChange={(e) => setEncryption(e.target.value)}
              >
                <option value="">All states</option>
                {Object.entries(ENCRYPTION_LABELS).map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label htmlFor="de-custody" className="mb-1 block text-xs text-muted-foreground">
                Custody
              </label>
              <Select
                id="de-custody"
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
              <label htmlFor="de-subtype" className="mb-1 block text-xs text-muted-foreground">
                Type
              </label>
              <Select
                id="de-subtype"
                value={subtype}
                onChange={(e) => setSubtype(e.target.value)}
              >
                <option value="">All types</option>
                {subtypes.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label htmlFor="de-source" className="mb-1 block text-xs text-muted-foreground">
                Source
              </label>
              <Select
                id="de-source"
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
              <label htmlFor="de-findings" className="mb-1 block text-xs text-muted-foreground">
                Has findings
              </label>
              <Select
                id="de-findings"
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
          </div>

          {rows.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              Nothing matches the current filters.
            </p>
          ) : (
            <div className="overflow-x-auto" {...scrollableProps}>
              <table className="w-full text-sm">
                <caption className="sr-only">
                  Stored resources and their encryption
                </caption>
                <thead>
                  <tr className="border-b border-border text-left text-xs uppercase tracking-wide text-muted-foreground">
                    {[
                      "Resource",
                      "Type",
                      "Provider / source / region",
                      "Encryption",
                      "Custody",
                      "Findings",
                    ].map((c) => (
                      <th key={c} scope="col" className="py-2 pr-4">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => (
                    <Row
                      key={a.id}
                      a={a}
                      provider={assetProvider(a, sourceMap)}
                      sourceName={sourceMap.get(a.source_id ?? "")?.name ?? ""}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span>Showing {rows.length}</span>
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
    </div>
  );
}

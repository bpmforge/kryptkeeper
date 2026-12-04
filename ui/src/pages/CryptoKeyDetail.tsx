import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type CryptoRelation } from "../lib/api";
import {
  CLOUD_KEYS_PATH,
  CRYPTO_SOURCES_PATH,
  DATA_ENCRYPTION_PATH,
  encryptionLabel,
  formatWhen,
  isNotVisible,
  keyPath,
  providerLabel,
  rotationLabel,
  rotationTone,
  severityTone,
  stateLabel,
  stateTone,
  strengthLabel,
} from "../lib/cryptoEstate";
import { Badge, Panel, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { AccessTab } from "../components/AccessTab";
import {
  CryptoError,
  CustodyBadge,
  EncryptionBadge,
  NativeId,
  PreviewBadge,
  QuantumBadge,
  SeverityBadge,
} from "../components/CryptoBadges";

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-muted-foreground">
        {label}
      </dt>
      <dd className="mt-0.5 text-sm text-foreground">{children}</dd>
    </div>
  );
}

function RelationLink({ r }: { r: CryptoRelation }) {
  if (r.type === "crypto_asset" && r.kind === "key" && r.id)
    return (
      <Link to={keyPath(r.id)} className="text-primary hover:underline">
        {r.name || r.id}
      </Link>
    );
  return <span>{r.name || r.id}</span>;
}

export default function CryptoKeyDetail() {
  const { id = "" } = useParams();
  const detail = useQuery({
    queryKey: ["crypto-asset", id],
    queryFn: () => api.cryptoAsset(id),
    retry: false,
    staleTime: 30_000,
  });
  const blast = useQuery({
    queryKey: ["crypto-key-blast", id],
    queryFn: () => api.cryptoKeyBlastRadius(id),
    retry: false,
    staleTime: 30_000,
    enabled: detail.isSuccess,
  });

  const d = detail.data?.data;
  const asset = d?.asset;
  const relations = d?.relations ?? [];
  const protects = relations.filter(
    (r) => r.direction === "out" && r.relation === "protects",
  );
  const wraps = relations.filter(
    (r) => r.direction === "out" && r.relation === "wraps",
  );
  const wrappedBy = relations.filter(
    (r) => r.direction === "in" && r.relation === "wraps",
  );
  const findings = d?.findings ?? [];
  const title = asset?.name || asset?.native_id || "Key";

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title={title}
        description="One stored cloud key: who owns it, how it is managed and what depends on it. Read only; nothing on this page changes a key."
        actions={<PreviewBadge />}
      />
      <Link to={CLOUD_KEYS_PATH} className="inline-block text-sm text-primary hover:underline">
        Back to Cloud Keys
      </Link>
      <Link
        to={`/actions?asset=${encodeURIComponent(id)}`}
        className="ml-4 inline-block text-sm text-primary hover:underline"
      >
        Propose a fix
      </Link>

      {detail.isLoading ? (
        <StateMessage title="Loading" message="Reading the key…" />
      ) : detail.error ? (
        errorStatusIs404(detail.error) ? (
          <StateMessage
            tone="error"
            title="Key not found"
            message="This key is not in the inventory. It may belong to another tenant or have been removed with its source."
          />
        ) : (
          <CryptoError error={detail.error} onRetry={() => detail.refetch()} />
        )
      ) : !asset ? null : (
        <>
          {isNotVisible(asset) ? (
            <StateMessage
              title="Not visible to this account"
              message="A resource names this key, but the credentials of the source cannot describe it, usually because the key lives in another account or the credentials lack permission to read it. Only what the resource says about it is shown. Check the source's access on the Sources page."
              action={
                <Link
                  to={CRYPTO_SOURCES_PATH}
                  className="text-sm text-primary hover:underline"
                >
                  Go to Sources
                </Link>
              }
            />
          ) : null}

          <Panel title="Key facts">
            <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Fact label="Identifier">
                <NativeId value={asset.native_id} />
              </Fact>
              <Fact label="Source">
                {d?.source ? (
                  <Link
                    to={CRYPTO_SOURCES_PATH}
                    className="text-primary hover:underline"
                  >
                    {d.source.name}
                  </Link>
                ) : (
                  "Unknown"
                )}
                {d?.source ? ` (${providerLabel(d.source.provider)})` : ""}
              </Fact>
              <Fact label="Account / region">
                {[asset.account, asset.region].filter(Boolean).join(" · ") ||
                  "—"}
              </Fact>
              <Fact label="Custody">
                <CustodyBadge value={asset.custody} />
              </Fact>
              <Fact label="State">
                <Badge tone={stateTone(asset.state)}>
                  {stateLabel(asset.state)}
                </Badge>
              </Fact>
              <Fact label="Algorithm">{asset.algorithm || "—"}</Fact>
              <Fact label="Strength">{strengthLabel(asset.strength_bits)}</Fact>
              <Fact label="Usage">{asset.usage || "—"}</Fact>
              <Fact label="Rotation">
                <Badge tone={rotationTone(asset)}>{rotationLabel(asset)}</Badge>
              </Fact>
              <Fact label="Quantum readiness">
                <QuantumBadge value={asset.pqc_readiness} />
              </Fact>
              <Fact label="First seen">{formatWhen(asset.first_seen_at)}</Fact>
              <Fact label="Last seen">{formatWhen(asset.last_seen_at)}</Fact>
            </dl>
          </Panel>

          <Panel title={`Findings (${findings.length})`}>
            {findings.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No findings for this key.
              </p>
            ) : (
              <ul className="space-y-3">
                {findings.map((f) => (
                  <li
                    key={`${f.code}-${f.asset_id}`}
                    className="flex flex-wrap items-start gap-2"
                  >
                    <SeverityBadge value={f.severity} />
                    <div className="min-w-0 flex-1 text-sm">
                      <p className="text-foreground">{f.message || f.code}</p>
                      <p className="mt-0.5 font-mono text-xs text-muted-foreground">
                        {f.code}
                        {f.suppressed ? " · suppressed by an exception" : ""}
                        {f.first_seen ? ` · first seen ${formatWhen(f.first_seen)}` : ""}
                      </p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title={`What this key protects (${protects.length})`}>
            {protects.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                This key protects nothing the inventory knows about.
              </p>
            ) : (
              <ul className="divide-y divide-border">
                {protects.map((r) => (
                  <li
                    key={r.id}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-sm"
                  >
                    <Link
                      to={`${DATA_ENCRYPTION_PATH}?q=${encodeURIComponent(r.name ?? "")}`}
                      className="font-medium text-primary hover:underline"
                    >
                      {r.name || r.id}
                    </Link>
                    <span className="text-xs text-muted-foreground">
                      {r.subtype}
                    </span>
                    <EncryptionBadge value={r.encryption} />
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
                  Keys this key wraps ({wraps.length})
                </h3>
                {wraps.length === 0 ? (
                  <p className="mt-1 text-sm text-muted-foreground">None.</p>
                ) : (
                  <ul className="mt-1 space-y-1 text-sm">
                    {wraps.map((r) => (
                      <li key={r.id}>
                        <RelationLink r={r} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
                  Wrapped by ({wrappedBy.length})
                </h3>
                {wrappedBy.length === 0 ? (
                  <p className="mt-1 text-sm text-muted-foreground">
                    Not wrapped by another key.
                  </p>
                ) : (
                  <ul className="mt-1 space-y-1 text-sm">
                    {wrappedBy.map((r) => (
                      <li key={r.id}>
                        <RelationLink r={r} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </Panel>

          <Panel title="Access" subtitle="Who and what can reach this key">
            <AccessTab type="crypto_asset" id={id} />
          </Panel>

          <Panel
            title="Blast radius"
            subtitle="What stops working if this key is disabled or deleted"
          >
            {blast.isLoading ? (
              <p className="text-sm text-muted-foreground">Calculating…</p>
            ) : blast.error ? (
              <CryptoError error={blast.error} />
            ) : (
              <BlastBody data={blast.data?.data} />
            )}
          </Panel>
        </>
      )}
    </div>
  );
}

function errorStatusIs404(e: unknown) {
  return (e as { status?: number } | null)?.status === 404;
}

function BlastBody({
  data,
}: {
  data?: import("../lib/api").KeyBlastRadius;
}) {
  const total = data?.total_affected ?? 0;
  const groups = Object.entries(data?.affected_assets ?? {});
  return (
    <div className="space-y-3">
      <p className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-2xl font-black text-foreground">{total}</span>
        <span>affected</span>
        <Badge tone={severityTone(data?.severity === "none" ? "" : data?.severity)}>
          Severity: {data?.severity ?? "none"}
        </Badge>
      </p>
      {total === 0 ? (
        <p className="text-sm text-muted-foreground">
          Nothing in the inventory depends on this key.
        </p>
      ) : (
        groups.map(([kind, items]) => (
          <div key={kind}>
            <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
              {kind.replace(/_/g, " ")} ({items.length})
            </h3>
            <ul className="mt-1 space-y-0.5 text-sm">
              {items.map((a) => (
                <li key={a.id}>
                  {a.name || a.id}
                  {a.subtype ? (
                    <span className="text-xs text-muted-foreground">
                      {" "}
                      · {a.subtype}
                    </span>
                  ) : null}
                  {a.encryption ? (
                    <span className="text-xs text-muted-foreground">
                      {" "}
                      · {encryptionLabel(a.encryption)}
                    </span>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ))
      )}
    </div>
  );
}

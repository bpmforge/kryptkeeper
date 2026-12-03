import { useMemo } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import { api, type CryptoAsset, type CryptoSource } from "../lib/api";
import type { AgentInfo } from "../lib/models";
import { scrollableProps } from "../lib/scrollable";
import { formatWhen, relativeTime } from "../lib/cryptoEstate";
import {
  DB_SUBTYPES,
  KEY_MANAGER_LABELS,
  KEY_PROTECTION_LABELS,
  NATIVE_LABELS,
  PROVIDER_ORDER_LABELS,
  SECRETS_ENCRYPTION_LABELS,
  SUBTYPE,
  VOLUME_KEY_SUBTYPES,
  attr,
  hostFiles,
  kdfText,
  keyFileFindingCodes,
  keyProtectionTone,
  needsOptIn,
  nativeTone,
  num,
  orDash,
  statusLabel,
  storageStatus,
  headersStatus,
  str,
  techLabel,
  unlockText,
  cipherText,
  keyBitsText,
} from "../lib/hostEncryption";
import { Badge, MetricCard, Panel, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../components/ui/tabs";
import {
  CryptoError,
  FindingsCell,
  MacOSPreviewNote,
  SeverityBadge,
} from "../components/CryptoBadges";
import {
  OptInSteps,
  VolumeTable,
} from "../components/HostEncryptionPanel";

type Q = { data?: { data?: { assets?: CryptoAsset[]; next_cursor?: string } } };
const assetsOf = (q: Q): CryptoAsset[] => q.data?.data?.assets ?? [];
const truncated = (qs: Q[]) => qs.some((q) => !!q.data?.data?.next_cursor);

function useAssets(subtypes: readonly string[]) {
  const qs = useQueries({
    queries: subtypes.map((subtype) => ({
      queryKey: ["crypto-assets", subtype],
      queryFn: () => api.cryptoAssets({ subtype, limit: 500 }),
      retry: false,
    })),
  });
  return {
    qs,
    loading: qs.some((q) => q.isLoading),
    error: qs.find((q) => q.error)?.error ?? null,
    refetch: () => qs.forEach((q) => void q.refetch()),
    assets: qs.flatMap((q) => assetsOf(q as Q)),
    truncated: truncated(qs as Q[]),
  };
}

function useSourceNames() {
  const sources = useQuery({
    queryKey: ["crypto-sources"],
    queryFn: api.cryptoSources,
    retry: false,
  });
  const byId = useMemo(() => {
    const m = new Map<string, CryptoSource>();
    for (const s of sources.data?.data ?? []) if (s.id) m.set(s.id, s);
    return m;
  }, [sources.data]);
  const nameOf = (a: CryptoAsset) =>
    byId.get(a.source_id ?? "")?.name ?? "Unknown source";
  return { nameOf, sources };
}

function Th({ cols }: { cols: string[] }) {
  return (
    <thead className="text-xs uppercase tracking-wide text-muted-foreground">
      <tr>
        {cols.map((c) => (
          <th key={c} scope="col" className="pb-2 pr-4">
            {c}
          </th>
        ))}
      </tr>
    </thead>
  );
}

function TabState({
  loading,
  error,
  onRetry,
  empty,
  emptyTitle,
  emptyMessage,
  children,
}: {
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  empty: boolean;
  emptyTitle: string;
  emptyMessage: string;
  children: React.ReactNode;
}) {
  if (loading) return <StateMessage title="Loading" message="Reading the inventory…" />;
  if (error) return <CryptoError error={error} onRetry={onRetry} />;
  if (empty) return <StateMessage title={emptyTitle} message={emptyMessage} />;
  return <>{children}</>;
}

const MORE = (
  <p className="mt-2 text-xs text-muted-foreground">
    Showing the first 500 assets of this type.
  </p>
);

// ---- Disks -----------------------------------------------------------------

function DisksTab({ agents }: { agents: AgentInfo[] }) {
  const vols = useAssets([SUBTYPE.volume, SUBTYPE.swap]);
  const keys = useAssets(VOLUME_KEY_SUBTYPES);
  const { nameOf } = useSourceNames();

  const hosts = useMemo(() => {
    const m = new Map<string, { vols: CryptoAsset[]; swaps: CryptoAsset[] }>();
    for (const a of vols.assets) {
      const k = nameOf(a);
      const e = m.get(k) ?? { vols: [], swaps: [] };
      (a.subtype === SUBTYPE.swap ? e.swaps : e.vols).push(a);
      m.set(k, e);
    }
    return [...m.entries()];
    // nameOf closes over the cached sources; vols.assets drives recomputation.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vols.assets]);

  const notOptedIn = agents.filter(needsOptIn);

  return (
    <div className="space-y-5">
      <TabState
        loading={vols.loading}
        error={vols.error}
        onRetry={vols.refetch}
        empty={hosts.length === 0}
        emptyTitle="No volumes yet"
        emptyMessage="No host has reported a volume yet. Volumes come from agents (1.6 or later) and from agentless SSH and WinRM scans (1.6.1 or later)."
      >
        {hosts.map(([name, e]) => (
          <Panel key={name} title={name}>
            <VolumeTable
              volumes={e.vols}
              swaps={e.swaps}
              caption={`Volumes of ${name}`}
            />
          </Panel>
        ))}
        {vols.truncated ? MORE : null}
      </TabState>

      {keys.assets.length > 0 ? (
        <Panel
          title="Volume keys"
          subtitle="Algorithm and key derivation of each volume key. No key material is ever read."
        >
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Volume keys</caption>
              <Th cols={["Host", "Key", "Cipher", "Key size", "KDF", "Unlock methods", "Findings"]} />
              <tbody>
                {keys.assets.map((k) => (
                  <tr key={k.id} className="border-t border-border align-top">
                    <td className="py-2 pr-4">{nameOf(k)}</td>
                    <td className="py-2 pr-4 font-mono text-xs">{k.name || k.native_id}</td>
                    <td className="py-2 pr-4">{cipherText(k)}</td>
                    <td className="py-2 pr-4">{keyBitsText(k)}</td>
                    <td className="py-2 pr-4">{kdfText(k)}</td>
                    <td className="py-2 pr-4">{unlockText(attr(k, "unlock"))}</td>
                    <td className="py-2">
                      <FindingsCell count={k.finding_count} severity={k.top_severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : null}

      {notOptedIn.length > 0 ? (
        <Panel
          title="Hosts that have not opted in to reading disk headers"
          subtitle="Their volumes show what is known without it. The cipher, key size, key derivation and unlock methods stay Unknown, which is not the same as weak or absent."
        >
          <ul className="mb-4 space-y-1 text-sm">
            {notOptedIn.map((h) => (
              <li key={h.id} className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-foreground">{h.name}</span>
                <Badge>{statusLabel(headersStatus(h) || storageStatus(h))}</Badge>
              </li>
            ))}
          </ul>
          <OptInSteps />
        </Panel>
      ) : null}
    </div>
  );
}

// ---- Databases -------------------------------------------------------------

function DatabasesTab() {
  const dbs = useAssets(DB_SUBTYPES);
  const { nameOf } = useSourceNames();
  return (
    <TabState
      loading={dbs.loading}
      error={dbs.error}
      onRetry={dbs.refetch}
      empty={dbs.assets.length === 0}
      emptyTitle="No databases yet"
      emptyMessage="No agent has found a PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server or Redis listener."
    >
      <div className="overflow-x-auto" {...scrollableProps}>
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Databases on hosts</caption>
          <Th
            cols={["Host", "Technology", "Port", "Data directory", "Volume", "Native encryption", "Key manager", "Findings"]}
          />
          <tbody>
            {dbs.assets.map((a) => {
              const native = str(attr(a, "native_encryption")) || "unknown";
              const port = num(attr(a, "port"));
              const volEnc = str(attr(a, "volume_encryption"));
              const mgr = str(attr(a, "key_manager")) || "unknown";
              return (
                <tr key={a.id} className="border-t border-border align-top">
                  <td className="py-2 pr-4">{nameOf(a)}</td>
                  <td className="py-2 pr-4">{techLabel(a)}</td>
                  <td className="py-2 pr-4">{port ? port : "—"}</td>
                  <td className="py-2 pr-4 font-mono text-xs">{orDash(attr(a, "data_dir"))}</td>
                  <td className="py-2 pr-4">
                    {volEnc === "host_fde"
                      ? "Encrypted"
                      : volEnc === "none"
                        ? "Not encrypted"
                        : volEnc
                          ? "Unknown"
                          : "—"}
                  </td>
                  <td className="py-2 pr-4">
                    <Badge tone={nativeTone(native)}>{NATIVE_LABELS[native] ?? native}</Badge>
                  </td>
                  <td className="py-2 pr-4">{KEY_MANAGER_LABELS[mgr] ?? mgr}</td>
                  <td className="py-2">
                    <FindingsCell count={a.finding_count} severity={a.top_severity} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {dbs.truncated ? MORE : null}
    </TabState>
  );
}

// ---- Key files -------------------------------------------------------------

function KeyFilesTab({ agents }: { agents: AgentInfo[] }) {
  const rows = agents.flatMap((g) =>
    hostFiles(g)
      .filter((f) => f.key_protection || f.keystore)
      .map((f) => ({ host: g.name, f })),
  );
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground">
        Only hosts that run an agent are covered in 1.6. Agentless SSH targets
        do not report key file protection. Only the header lines of a key file
        are read; a passphrase, key bytes and salts are never read.
      </p>
      {rows.length === 0 ? (
        <StateMessage
          title="No key file facts yet"
          message="No agent has reported how a private key file or keystore is protected."
        />
      ) : (
        <div className="overflow-x-auto" {...scrollableProps}>
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Key files and keystores</caption>
            <Th cols={["Host", "Path", "Kind", "Protection", "Keystore", "Findings"]} />
            <tbody>
              {rows.map(({ host, f }) => {
                const codes = keyFileFindingCodes(f);
                const ks = f.keystore;
                return (
                  <tr key={`${host}:${f.path}`} className="border-t border-border align-top">
                    <td className="py-2 pr-4">{host}</td>
                    <td className="py-2 pr-4 font-mono text-xs">{f.path}</td>
                    <td className="py-2 pr-4">{f.kind}</td>
                    <td className="py-2 pr-4">
                      {f.key_protection ? (
                        <>
                          <Badge tone={keyProtectionTone(f.key_protection)}>
                            {KEY_PROTECTION_LABELS[f.key_protection] ?? f.key_protection}
                          </Badge>
                          {f.key_protection_detail ? (
                            <span className="ml-1 text-xs text-muted-foreground">
                              {f.key_protection_detail}
                            </span>
                          ) : null}
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="py-2 pr-4 text-xs">
                      {ks ? (
                        <>
                          {(ks.format ?? "").toUpperCase()}
                          {ks.bag_algorithms?.length ? `, bags ${ks.bag_algorithms.join(", ")}` : ""}
                          {ks.mac_algorithm
                            ? `, MAC ${ks.mac_algorithm}${ks.mac_iterations ? ` x ${ks.mac_iterations}` : ""}`
                            : ""}
                          {ks.default_password ? (
                            <Badge tone="danger">Default password</Badge>
                          ) : null}
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="py-2">
                      {codes.length ? (
                        <span className="flex flex-wrap gap-1">
                          {codes.map((c) => (
                            <Badge key={c} tone="warning">
                              {c}
                            </Badge>
                          ))}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">None</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ---- Kubernetes ------------------------------------------------------------

function firstProviderText(a: CryptoAsset): string {
  const p = str(attr(a, "secrets_first_provider"));
  if (!p) return "—";
  const v = str(attr(a, "secrets_first_api_version"));
  return `${PROVIDER_ORDER_LABELS[p] ?? p}${v ? ` (${v})` : ""}`;
}

function KubernetesTab() {
  const k8s = useAssets([SUBTYPE.k8s]);
  const { nameOf } = useSourceNames();
  return (
    <TabState
      loading={k8s.loading}
      error={k8s.error}
      onRetry={k8s.refetch}
      empty={k8s.assets.length === 0}
      emptyTitle="No clusters yet"
      emptyMessage="No agent found a control plane, and no EKS, AKS or GKE cluster is in a source. Managed clusters are opt-in services on a cloud source."
    >
      <div className="overflow-x-auto" {...scrollableProps}>
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Kubernetes clusters</caption>
          <Th
            cols={["Source", "Cluster", "Managed by", "Secrets encryption", "Provider order", "Config", "Findings"]}
          />
          <tbody>
            {k8s.assets.map((a) => {
              const managed = attr(a, "managed") === true;
              const se = str(attr(a, "secrets_encryption"));
              const enc =
                a.encryption === "none"
                  ? { label: "Plain text", tone: "danger" as const }
                  : a.encryption === "unknown" || !a.encryption
                    ? { label: "Unknown", tone: "neutral" as const }
                    : { label: "Encrypted", tone: "success" as const };
              return (
                <tr key={a.id} className="border-t border-border align-top">
                  <td className="py-2 pr-4">{nameOf(a)}</td>
                  <td className="py-2 pr-4 font-mono text-xs">{a.name || a.native_id}</td>
                  <td className="py-2 pr-4">
                    {managed ? orDash(attr(a, "provider")) : "Self-managed"}
                  </td>
                  <td className="py-2 pr-4">
                    {managed ? (
                      <Badge tone={se === "off" ? "danger" : se === "unknown" || !se ? "neutral" : "success"}>
                        {SECRETS_ENCRYPTION_LABELS[se] ?? (se || "Unknown")}
                      </Badge>
                    ) : (
                      <Badge tone={enc.tone}>{enc.label}</Badge>
                    )}
                  </td>
                  <td className="py-2 pr-4">{managed ? "—" : firstProviderText(a)}</td>
                  <td className="py-2 pr-4 text-xs">
                    {managed
                      ? "—"
                      : orDash(attr(a, "source")) +
                        (str(attr(a, "mode")) ? ` (${str(attr(a, "mode"))})` : "")}
                  </td>
                  <td className="py-2">
                    <FindingsCell count={a.finding_count} severity={a.top_severity} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {k8s.truncated ? MORE : null}
    </TabState>
  );
}

// ---- Secret managers -------------------------------------------------------

function oldest(items: CryptoAsset[], key: string): string {
  const times = items
    .map((a) => str(attr(a, key)))
    .filter(Boolean)
    .sort();
  return times.length ? formatWhen(times[0]) : "—";
}

function SecretManagersTab() {
  const sm = useAssets([
    SUBTYPE.vaultServer,
    SUBTYPE.vaultKV,
    SUBTYPE.vaultTransit,
    SUBTYPE.azureSecret,
    SUBTYPE.gcpSecret,
  ]);
  const { nameOf } = useSourceNames();
  const by = (s: string) => sm.assets.filter((a) => a.subtype === s);
  const servers = by(SUBTYPE.vaultServer);
  const transit = by(SUBTYPE.vaultTransit);
  const groups: { title: string; items: CryptoAsset[] }[] = [
    { title: "Vault and OpenBao KV secrets", items: by(SUBTYPE.vaultKV) },
    { title: "Azure Key Vault secrets", items: by(SUBTYPE.azureSecret) },
    { title: "Google Secret Manager secrets", items: by(SUBTYPE.gcpSecret) },
  ];
  return (
    <TabState
      loading={sm.loading}
      error={sm.error}
      onRetry={sm.refetch}
      empty={sm.assets.length === 0}
      emptyTitle="No secret managers yet"
      emptyMessage="Add a Vault or OpenBao source, or turn on the Key Vault secrets or Secret Manager service on an Azure or GCP source."
    >
      <div className="space-y-5">
        {servers.length > 0 ? (
          <Panel title="Vault and OpenBao servers">
            <div className="overflow-x-auto" {...scrollableProps}>
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Vault and OpenBao servers</caption>
                <Th cols={["Source", "Server", "Version", "Seal", "Threshold", "Storage", "Audit devices", "Findings"]} />
                <tbody>
                  {servers.map((a) => {
                    const sealed = attr(a, "sealed") === true;
                    return (
                      <tr key={a.id} className="border-t border-border align-top">
                        <td className="py-2 pr-4">{nameOf(a)}</td>
                        <td className="py-2 pr-4">
                          {orDash(attr(a, "server_kind"))}
                          {sealed ? <Badge tone="warning">Sealed</Badge> : null}
                        </td>
                        <td className="py-2 pr-4">{orDash(attr(a, "version"))}</td>
                        <td className="py-2 pr-4">{orDash(attr(a, "seal_type"))}</td>
                        <td className="py-2 pr-4">
                          {num(attr(a, "seal_threshold")) !== undefined
                            ? `${num(attr(a, "seal_threshold"))} of ${num(attr(a, "seal_shares")) ?? "?"}`
                            : "—"}
                        </td>
                        <td className="py-2 pr-4">{orDash(attr(a, "storage_type"))}</td>
                        <td className="py-2 pr-4">
                          {num(attr(a, "audit_devices")) ?? "Unknown"}
                        </td>
                        <td className="py-2">
                          <FindingsCell count={a.finding_count} severity={a.top_severity} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>
        ) : null}

        <Panel
          title="Stored secrets"
          subtitle="Counts and age only. A secret value is never read."
        >
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Stored secrets by manager</caption>
              <Th cols={["Manager", "Secrets", "Oldest change", "With findings"]} />
              <tbody>
                {groups.map((g) => (
                  <tr key={g.title} className="border-t border-border">
                    <td className="py-2 pr-4">{g.title}</td>
                    <td className="py-2 pr-4">{g.items.length}</td>
                    <td className="py-2 pr-4">{oldest(g.items, "last_changed_at")}</td>
                    <td className="py-2">{g.items.filter((a) => a.finding_count).length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        {transit.length > 0 ? (
          <Panel title="Vault transit keys">
            <div className="overflow-x-auto" {...scrollableProps}>
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Vault transit keys</caption>
                <Th cols={["Source", "Key", "Algorithm", "Strength", "Auto rotation", "Last rotated", "Exportable", "Findings"]} />
                <tbody>
                  {transit.map((a) => (
                    <tr key={a.id} className="border-t border-border align-top">
                      <td className="py-2 pr-4">{nameOf(a)}</td>
                      <td className="py-2 pr-4 font-mono text-xs">{a.name || a.native_id}</td>
                      <td className="py-2 pr-4">{orDash(a.algorithm)}</td>
                      <td className="py-2 pr-4">{a.strength_bits ? `${a.strength_bits} bits` : "Unknown"}</td>
                      <td className="py-2 pr-4">
                        {a.rotation_enabled === true ? "On" : a.rotation_enabled === false ? "Off" : "Unknown"}
                      </td>
                      <td className="py-2 pr-4">
                        {str(attr(a, "last_rotated_at")) ? relativeTime(str(attr(a, "last_rotated_at"))) : "—"}
                      </td>
                      <td className="py-2 pr-4">
                        {attr(a, "exportable") === true || attr(a, "allow_plaintext_backup") === true ? (
                          <Badge tone="danger">Yes</Badge>
                        ) : attr(a, "exportable") === false ? (
                          "No"
                        ) : (
                          "Unknown"
                        )}
                      </td>
                      <td className="py-2">
                        <FindingsCell count={a.finding_count} severity={a.top_severity} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        ) : null}
        {sm.truncated ? MORE : null}
      </div>
    </TabState>
  );
}

// ---- Page ------------------------------------------------------------------

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export default function HostEncryption() {
  const summary = useQuery({
    queryKey: ["crypto-summary"],
    queryFn: api.cryptoSummary,
    retry: false,
  });
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: api.agents,
    retry: false,
  });
  const agentList = useMemo(() => agents.data?.agents ?? [], [agents.data]);
  const he = summary.data?.data?.host_encryption;
  const bySev = he?.findings_by_severity ?? {};

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Host encryption"
        description="Whether disks, databases, Kubernetes Secrets and secret managers are encrypted at rest, as agents and sources report it. A fact the reader could not see is shown as Unknown, never as Not encrypted."
        actions={<MacOSPreviewNote />}
      />

      {summary.error ? (
        <CryptoError error={summary.error} onRetry={() => void summary.refetch()} />
      ) : (
        <section aria-label="Host encryption totals" className="space-y-3">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <MetricCard
              label="Hosts with unencrypted data volumes"
              value={he?.volumes?.unencrypted ?? 0}
              tone={(he?.volumes?.unencrypted ?? 0) > 0 ? "danger" : "neutral"}
            />
            <MetricCard
              label="Databases with no encryption at rest"
              value={he?.databases?.no_encryption_at_rest ?? 0}
              tone={(he?.databases?.no_encryption_at_rest ?? 0) > 0 ? "danger" : "neutral"}
            />
            <MetricCard
              label="Clusters storing Secrets in plain text"
              value={he?.kubernetes?.secrets_not_encrypted ?? 0}
              tone={(he?.kubernetes?.secrets_not_encrypted ?? 0) > 0 ? "danger" : "neutral"}
            />
            <MetricCard label="Vault servers" value={he?.vault_servers ?? 0} />
          </div>
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-muted-foreground">Open host encryption findings</span>
            {SEVERITIES.filter((s) => (bySev[s] ?? 0) > 0).length === 0 ? (
              <span className="text-muted-foreground">None</span>
            ) : (
              SEVERITIES.filter((s) => (bySev[s] ?? 0) > 0).map((s) => (
                <span key={s} className="inline-flex items-center gap-1">
                  <SeverityBadge value={s} />
                  <span>{bySev[s]}</span>
                </span>
              ))
            )}
          </p>
        </section>
      )}

      <Tabs defaultValue="disks">
        <TabsList className="group-data-horizontal/tabs:h-9">
          {[
            ["disks", "Disks"],
            ["databases", "Databases"],
            ["keyfiles", "Key files"],
            ["kubernetes", "Kubernetes"],
            ["secrets", "Secret managers"],
          ].map(([v, l]) => (
            <TabsTrigger key={v} value={v} className="h-full flex-none px-3 py-1">
              {l}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="disks">
          <DisksTab agents={agentList} />
        </TabsContent>
        <TabsContent value="databases">
          <DatabasesTab />
        </TabsContent>
        <TabsContent value="keyfiles">
          <KeyFilesTab agents={agentList} />
        </TabsContent>
        <TabsContent value="kubernetes">
          <KubernetesTab />
        </TabsContent>
        <TabsContent value="secrets">
          <SecretManagersTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}

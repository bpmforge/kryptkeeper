import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type CryptoAsset, type CryptoSource } from "../lib/api";
import type { AgentInfo } from "../lib/models";
import { scrollableProps } from "../lib/scrollable";
import { formatWhen } from "../lib/cryptoEstate";
import {
  NOT_COLLECTING,
  OPT_IN_STEPS,
  PAIRING_CLASSES,
  PAIRING_HINTS,
  PAIRING_LABELS,
  attr,
  bondPairingClass,
  isAdapter,
  isBond,
  keyTypes,
  leKeySize,
  pairingTone,
  shortRef,
  statusLabel,
  yesNo,
  type PairingClass,
} from "../lib/bluetooth";
import { Badge, MetricCard, Panel, StateMessage } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import {
  CryptoError,
  ExperimentalBadge,
  FindingsCell,
  PreviewBadge,
} from "../components/CryptoBadges";

const approx = (iso?: unknown) =>
  typeof iso === "string" && iso ? `about ${formatWhen(iso)}` : "—";
const list = (v: unknown) =>
  Array.isArray(v) && v.length ? v.join(", ") : "—";
const text = (v: unknown) => (typeof v === "string" && v ? v : "—");

function OptInSteps({ hosts }: { hosts: AgentInfo[] }) {
  return (
    <Panel
      title="Hosts that are not collecting Bluetooth"
      subtitle="Bluetooth posture is off until a host opts in. A host listed here has not reported bonds, which is not the same as having none."
    >
      <ul className="mb-4 space-y-1 text-sm">
        {hosts.map((h) => (
          <li key={h.id} className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-foreground">{h.name}</span>
            <Badge>{statusLabel(h.host_report?.bluetooth_status)}</Badge>
          </li>
        ))}
      </ul>
      <p className="text-sm font-medium text-foreground">To opt a host in</p>
      <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm text-foreground">
        {OPT_IN_STEPS.map((s) => (
          <li key={s.text}>
            {s.text}
            {s.code ? (
              <pre className="mt-1 overflow-x-auto rounded-md bg-muted/60 p-2 font-mono text-xs">
                <code>{s.code}</code>
              </pre>
            ) : null}
          </li>
        ))}
      </ol>
    </Panel>
  );
}

function AdapterTable({ adapters }: { adapters: CryptoAsset[] }) {
  return (
    <div className="overflow-x-auto" {...scrollableProps}>
      <table className="w-full text-left text-sm">
        <caption className="sr-only">Bluetooth adapters</caption>
        <thead className="text-xs uppercase tracking-wide text-muted-foreground">
          <tr>
            {[
              "Adapter",
              "Secure Connections supported",
              "Secure Connections enabled",
              "SC-only mode",
              "Debug keys",
              "Minimum key size",
              "Findings",
            ].map((c) => (
              <th key={c} scope="col" className="pb-2 pr-4">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {adapters.map((a) => {
            const scOnly = attr(a, "sc_only");
            const src = text(attr(a, "sc_only_source"));
            const debug = attr(a, "debug_keys") === true || attr(a, "use_debug_keys") === true;
            const min = attr(a, "min_encrypt_key_size");
            return (
              <tr key={a.id} className="border-t border-border align-top">
                <td className="py-2 pr-4 font-mono text-xs">{a.name || a.native_id}</td>
                <td className="py-2 pr-4">{yesNo(attr(a, "sc_supported"))}</td>
                <td className="py-2 pr-4">{yesNo(attr(a, "sc_enabled"))}</td>
                <td className="py-2 pr-4">
                  {yesNo(scOnly)}
                  {scOnly === true && src !== "—" ? ` (${src})` : ""}
                </td>
                <td className="py-2 pr-4">
                  {debug ? <Badge tone="danger">Accepted</Badge> : yesNo(false)}
                </td>
                <td className="py-2 pr-4">
                  {typeof min === "number" ? `${min} bytes` : "—"}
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
  );
}

function BondTable({ cls, bonds }: { cls: PairingClass; bonds: CryptoAsset[] }) {
  return (
    <div>
      <h3 className="flex flex-wrap items-center gap-2 text-sm font-medium text-foreground">
        <Badge tone={pairingTone(cls)}>{PAIRING_LABELS[cls]}</Badge>
        <span>{bonds.length}</span>
        <span className="text-xs font-normal text-muted-foreground">
          {PAIRING_HINTS[cls]}
        </span>
      </h3>
      <div className="mt-2 overflow-x-auto" {...scrollableProps}>
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{PAIRING_LABELS[cls]} bonds</caption>
          <thead className="text-xs uppercase tracking-wide text-muted-foreground">
            <tr>
              {[
                "Device reference",
                "Technologies",
                "Vendor prefix",
                "Class",
                "Key types",
                "LE key size",
                "First bonded",
                "Last changed",
                "Findings",
              ].map((c) => (
                <th key={c} scope="col" className="pb-2 pr-4">
                  {c}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {bonds.map((b) => (
              <tr key={b.id} className="border-t border-border align-top">
                <td className="py-2 pr-4 font-mono text-xs">
                  {shortRef(b.native_id)}
                </td>
                <td className="py-2 pr-4">{list(attr(b, "technologies"))}</td>
                <td className="py-2 pr-4 font-mono text-xs">
                  {text(attr(b, "vendor_prefix"))}
                </td>
                <td className="py-2 pr-4">{text(attr(b, "major_class"))}</td>
                <td className="py-2 pr-4 text-xs">{keyTypes(b)}</td>
                <td className="py-2 pr-4">{leKeySize(b)}</td>
                <td className="py-2 pr-4">{approx(attr(b, "first_bonded_at"))}</td>
                <td className="py-2 pr-4">{approx(attr(b, "last_changed_at"))}</td>
                <td className="py-2">
                  <FindingsCell count={b.finding_count} severity={b.top_severity} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function HostPanel({
  name,
  agent,
  assets,
}: {
  name: string;
  agent?: AgentInfo;
  assets: CryptoAsset[];
}) {
  const adapters = assets.filter(isAdapter);
  const bonds = assets.filter(isBond);
  const byClass = new Map<PairingClass, CryptoAsset[]>();
  for (const b of bonds) {
    const c = bondPairingClass(b.attributes);
    byClass.set(c, [...(byClass.get(c) ?? []), b]);
  }
  const status = agent?.host_report?.bluetooth_status;
  return (
    <Panel
      title={name}
      subtitle={
        status ? `Bluetooth: ${statusLabel(status)}` : undefined
      }
    >
      <div className="space-y-5">
        {adapters.length > 0 ? (
          <AdapterTable adapters={adapters} />
        ) : (
          <p className="text-sm text-muted-foreground">No adapter reported.</p>
        )}
        {bonds.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No bonded devices reported on this host.
          </p>
        ) : (
          PAIRING_CLASSES.filter((c) => byClass.has(c)).map((c) => (
            <BondTable key={c} cls={c} bonds={byClass.get(c) ?? []} />
          ))
        )}
      </div>
    </Panel>
  );
}

export default function Bluetooth() {
  const summary = useQuery({
    queryKey: ["crypto-summary"],
    queryFn: api.cryptoSummary,
    retry: false,
  });
  const assets = useQuery({
    queryKey: ["crypto-assets", "radio_link"],
    queryFn: () => api.cryptoAssets({ kind: "radio_link", limit: 200 }),
    retry: false,
  });
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: api.agents,
    retry: false,
  });
  const sources = useQuery({
    queryKey: ["crypto-sources"],
    queryFn: api.cryptoSources,
    retry: false,
  });

  const all = useMemo(() => assets.data?.data?.assets ?? [], [assets.data]);
  const agentList = useMemo(() => agents.data?.agents ?? [], [agents.data]);
  const sourceById = useMemo(() => {
    const m = new Map<string, CryptoSource>();
    for (const s of sources.data?.data ?? []) if (s.id) m.set(s.id, s);
    return m;
  }, [sources.data]);

  const hosts = useMemo(() => {
    const m = new Map<string, CryptoAsset[]>();
    for (const a of all) {
      const k = a.source_id ?? "";
      m.set(k, [...(m.get(k) ?? []), a]);
    }
    return [...m.entries()].map(([id, items]) => {
      const name = sourceById.get(id)?.name ?? `Host ${shortRef(id)}`;
      const agent = agentList.find(
        (g) => g.name === name || name.startsWith(`${g.name} (`),
      );
      return { id, name, items, agent };
    });
  }, [all, sourceById, agentList]);

  const notCollecting = agentList.filter(
    (g) =>
      g.type !== "mac" &&
      g.type !== "windows" &&
      NOT_COLLECTING.has(g.host_report?.bluetooth_status ?? ""),
  );

  const bt = summary.data?.data?.bluetooth;
  const loading = assets.isLoading || agents.isLoading;
  const error = assets.error ?? agents.error;

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Bluetooth"
        description="Bluetooth adapters and bonded devices that Linux agents read from the host. A device is shown by a short salted reference, never by name or address, and no key is ever read."
        actions={
          <>
            <PreviewBadge />
            <ExperimentalBadge />
          </>
        }
      />

      {loading ? (
        <StateMessage title="Loading" message="Reading Bluetooth posture…" />
      ) : error ? (
        <CryptoError
          error={error}
          onRetry={() => {
            void assets.refetch();
            void agents.refetch();
          }}
        />
      ) : (
        <>
          <section aria-label="Bluetooth totals" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <MetricCard label="Adapters" value={bt?.adapters ?? 0} />
            <MetricCard label="Bonds" value={bt?.bonds ?? 0} />
            {PAIRING_CLASSES.map((c) => (
              <MetricCard
                key={c}
                label={PAIRING_LABELS[c]}
                value={bt?.by_pairing_class?.[c] ?? 0}
                tone={
                  (bt?.by_pairing_class?.[c] ?? 0) > 0 && pairingTone(c) === "danger"
                    ? "danger"
                    : "neutral"
                }
              />
            ))}
          </section>

          {notCollecting.length > 0 ? <OptInSteps hosts={notCollecting} /> : null}

          {hosts.length === 0 && notCollecting.length === 0 ? (
            <StateMessage
              title="No Bluetooth data yet"
              message="No agent has reported a Bluetooth adapter or bond."
            />
          ) : (
            hosts.map((h) => (
              <HostPanel key={h.id} name={h.name} agent={h.agent} assets={h.items} />
            ))
          )}
          {assets.data?.data?.next_cursor ? (
            <p className="text-xs text-muted-foreground">
              Showing the first 200 Bluetooth assets.
            </p>
          ) : null}
        </>
      )}
    </div>
  );
}

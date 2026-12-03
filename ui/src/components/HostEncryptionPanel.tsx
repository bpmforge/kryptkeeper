import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type CryptoAsset } from "../lib/api";
import type { AgentInfo } from "../lib/models";
import { scrollableProps } from "../lib/scrollable";
import {
  OPT_IN_STEPS,
  SUBTYPE,
  attr,
  cipherText,
  encryptionView,
  headersStatus,
  keyBitsText,
  layerLabel,
  needsOptIn,
  roleLabel,
  sourceForAgent,
  statusLabel,
  storageStatus,
  unlockText,
} from "../lib/hostEncryption";
import { Badge, Panel } from "./ui";
import { FindingsCell, MacOSPreviewNote } from "./CryptoBadges";

export function OptInSteps() {
  return (
    <div>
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
    </div>
  );
}

// An unknown value shows "Unknown" with the reader's reason beside it; only
// a reader that saw no encryption layer says "Not encrypted".
export function EncryptionCell({ asset }: { asset: CryptoAsset }) {
  const v = encryptionView(asset);
  return (
    <div className="space-y-0.5">
      <Badge tone={v.tone}>{v.label}</Badge>
      {v.reason ? (
        <p className="max-w-xs text-xs text-muted-foreground">{v.reason}</p>
      ) : null}
    </div>
  );
}

export function VolumeTable({
  volumes,
  swaps,
  caption,
}: {
  volumes: CryptoAsset[];
  swaps: CryptoAsset[];
  caption: string;
}) {
  const rows = [
    ...volumes.map((a) => ({ a, swap: false })),
    ...swaps.map((a) => ({ a, swap: true })),
  ];
  return (
    <div className="overflow-x-auto" {...scrollableProps}>
      <table className="w-full text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="text-xs uppercase tracking-wide text-muted-foreground">
          <tr>
            {[
              "Mount",
              "Role",
              "Encryption",
              "Layer",
              "Cipher",
              "Key size",
              "Unlock methods",
              "Findings",
            ].map((c) => (
              <th key={c} scope="col" className="pb-2 pr-4">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ a, swap }) => (
            <tr key={a.id} className="border-t border-border align-top">
              <td className="py-2 pr-4 font-mono text-xs">
                {swap ? `swap: ${a.name || a.native_id}` : a.name || a.native_id}
              </td>
              <td className="py-2 pr-4">{swap ? "Swap" : roleLabel(attr(a, "role"))}</td>
              <td className="py-2 pr-4">
                <EncryptionCell asset={a} />
              </td>
              <td className="py-2 pr-4">{layerLabel(attr(a, "layer_format"))}</td>
              <td className="py-2 pr-4">{cipherText(a)}</td>
              <td className="py-2 pr-4">{keyBitsText(a)}</td>
              <td className="py-2 pr-4">{unlockText(attr(a, "unlock"))}</td>
              <td className="py-2">
                <FindingsCell count={a.finding_count} severity={a.top_severity} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// W44-14: the Encryption panel on a host's agent card.
export function HostEncryptionPanel({ agent }: { agent: AgentInfo }) {
  const sources = useQuery({
    queryKey: ["crypto-sources"],
    queryFn: api.cryptoSources,
    retry: false,
  });
  const volumes = useQuery({
    queryKey: ["crypto-assets", SUBTYPE.volume],
    queryFn: () => api.cryptoAssets({ subtype: SUBTYPE.volume, limit: 500 }),
    retry: false,
  });
  const swaps = useQuery({
    queryKey: ["crypto-assets", SUBTYPE.swap],
    queryFn: () => api.cryptoAssets({ subtype: SUBTYPE.swap, limit: 500 }),
    retry: false,
  });

  const source = useMemo(
    () => sourceForAgent(agent, sources.data?.data ?? []),
    [agent, sources.data],
  );
  const mine = (q?: { data?: { assets?: CryptoAsset[] } }) =>
    (q?.data?.assets ?? []).filter((a) => !!source?.id && a.source_id === source.id);
  const vols = mine(volumes.data);
  const sw = mine(swaps.data);

  const status = storageStatus(agent);
  const headers = headersStatus(agent);
  const optIn = needsOptIn(agent);
  const loading = sources.isLoading || volumes.isLoading || swaps.isLoading;
  const failed = !!(sources.error || volumes.error || swaps.error);

  return (
    <Panel
      title="Encryption"
      subtitle="Disk, swap and database encryption this agent reported."
    >
      <div className="space-y-4" data-testid="host-encryption-panel">
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <MacOSPreviewNote />
          <span className="text-muted-foreground">Storage report</span>
          <Badge tone={status === "ok" ? "success" : "neutral"}>
            {statusLabel(status)}
          </Badge>
          {headers ? (
            <>
              <span className="text-muted-foreground">Disk headers</span>
              <Badge tone={headers === "ok" ? "success" : "neutral"}>
                {statusLabel(headers)}
              </Badge>
            </>
          ) : null}
        </p>

        {loading ? (
          <p className="text-sm text-muted-foreground">Reading volumes…</p>
        ) : failed ? (
          <p className="text-sm text-muted-foreground">
            The volume list could not be loaded.
          </p>
        ) : vols.length + sw.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No volumes reported by this host yet. An empty list here is not the
            same as having no encrypted volumes.
          </p>
        ) : (
          <VolumeTable
            volumes={vols}
            swaps={sw}
            caption={`Volumes of ${agent.name}`}
          />
        )}

        {optIn ? (
          <div className="space-y-2 rounded-md border border-border p-3">
            <p className="text-sm text-foreground">
              This host has not opted in to reading disk headers. Whether a
              volume is encrypted is known without it; the cipher, key size and
              unlock methods stay Unknown until it does.
            </p>
            <OptInSteps />
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

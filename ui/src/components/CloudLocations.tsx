import { useQuery } from "@tanstack/react-query";
import { api, type CertificateCloudLocation } from "../lib/api";
import { formatDateTime } from "./ui";

// W38-05: where cloud scans found this certificate. The links lived only in
// the database and the scan summary, so an operator could not find the ACM,
// Key Vault or Certificate Manager entry behind an inventory row.

const PROVIDER_TEXT: Record<string, string> = {
  "aws-acm": "AWS Certificate Manager",
  "azure-keyvault": "Azure Key Vault",
  "gcp-certmanager": "Google Certificate Manager",
};

const ACCOUNT_TEXT: Record<string, string> = {
  "aws-acm": "Account",
  "azure-keyvault": "Vault",
  "gcp-certmanager": "Project",
};

function Location({ loc }: { loc: CertificateCloudLocation }) {
  return (
    <li className="rounded-xl border border-border p-3 text-sm">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-medium text-foreground">{PROVIDER_TEXT[loc.provider] ?? loc.provider}</span>
        <span className={loc.currently_active ? "text-xs text-muted-foreground" : "text-xs font-medium text-state-attn"}>
          {loc.currently_active
            ? `Last seen ${formatDateTime(loc.last_seen_at)}`
            : `Deleted at the source, noticed ${formatDateTime(loc.removed_at ?? loc.last_seen_at)}`}
        </span>
      </div>
      <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
        {loc.account ? (
          <>
            <dt className="text-muted-foreground">{ACCOUNT_TEXT[loc.provider] ?? "Account"}</dt>
            <dd className="text-foreground">{loc.account}</dd>
          </>
        ) : null}
        {loc.region ? (
          <>
            <dt className="text-muted-foreground">Region</dt>
            <dd className="text-foreground">{loc.region}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">Resource</dt>
        <dd className="break-all font-mono text-foreground">{loc.resource_id}</dd>
        {loc.status ? (
          <>
            <dt className="text-muted-foreground">Status</dt>
            <dd className="text-foreground">
              {loc.status}
              {loc.in_use ? ", attached to a resource" : ""}
            </dd>
          </>
        ) : null}
      </dl>
    </li>
  );
}

export function CloudLocations({ fingerprint }: { fingerprint: string }) {
  const q = useQuery({
    queryKey: ["certificate-cloud-locations", fingerprint],
    queryFn: () => api.certificateCloudLocations(fingerprint),
    staleTime: 30_000,
    retry: false,
  });
  const data = q.data?.data;
  const locations = data?.locations ?? [];
  if (locations.length === 0) return null;
  return (
    <section className="space-y-2 text-sm" aria-label="Cloud locations">
      <div className="text-muted-foreground">Found in the cloud</div>
      {data?.removed_at_source ? (
        <p className="rounded-xl border border-state-attn/50 bg-state-attn/10 p-3 text-state-attn">
          Every cloud entry holding this certificate was deleted, and no endpoint serves it. It is kept as a record but no
          longer counted as active. A scan that finds it again brings it back.
        </p>
      ) : null}
      <ul className="space-y-2">
        {locations.map((loc) => (
          <Location key={`${loc.provider}|${loc.resource_id}`} loc={loc} />
        ))}
      </ul>
    </section>
  );
}

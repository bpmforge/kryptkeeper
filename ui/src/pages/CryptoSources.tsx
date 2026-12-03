import { useEffect, useMemo, useRef, useState } from "react";
import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Plus, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import {
  api,
  type CryptoSource,
  type CryptoSourceRequest,
} from "../lib/api";
import { useAuthz } from "../lib/auth";
import { scrollableProps } from "../lib/scrollable";
import {
  SERVICES,
  canWriteCryptoSources,
  errorClassText,
  formatWhen,
  providerLabel,
  relativeTime,
  scopeSummary,
  sourceStatus,
} from "../lib/cryptoEstate";
import {
  Badge,
  Button,
  Dialog,
  Input,
  Panel,
  Select,
  StateMessage,
} from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { CryptoError, PreviewBadge } from "../components/CryptoBadges";

const POLL_MS = 3000;
type Provider = "aws" | "azure" | "gcp" | "vault";

const splitList = (v: string) =>
  v
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);

type FormState = {
  provider: Provider;
  name: string;
  regions: string;
  services: string[];
  subscriptionId: string;
  vaultUrls: string;
  projectId: string;
  keyRings: string;
  kvMounts: string;
  transitMounts: string;
  pathPrefixes: string;
  maxSecrets: string;
  credentialRef: string;
  cloudIdentity: string;
  endpointUrl: string;
  schedule: string;
  enabled: boolean;
};

function initialForm(s?: CryptoSource): FormState {
  const sc = s?.scope ?? {};
  return {
    provider: (s?.provider as Provider) ?? "aws",
    name: s?.name ?? "",
    regions: (sc.regions ?? []).join(", "),
    services: sc.services ?? [],
    subscriptionId: sc.subscription_id ?? "",
    vaultUrls: (sc.vault_urls ?? []).join(", "),
    projectId: sc.project_id ?? "",
    keyRings: (sc.key_rings ?? []).join(", "),
    kvMounts: (sc.kv_mounts ?? []).join(", "),
    transitMounts: (sc.transit_mounts ?? []).join(", "),
    pathPrefixes: (sc.path_prefixes ?? []).join(", "),
    maxSecrets: sc.max_secrets ? String(sc.max_secrets) : "",
    credentialRef: s?.credential_ref ?? "",
    cloudIdentity: s?.cloud_identity ?? "",
    endpointUrl: s?.endpoint_url ?? "",
    schedule: String(s?.schedule_minutes ?? 360),
    enabled: s?.enabled ?? true,
  };
}

function buildRequest(f: FormState): CryptoSourceRequest {
  const scope: CryptoSourceRequest["scope"] = { services: f.services };
  if (f.provider === "aws") scope.regions = splitList(f.regions);
  if (f.provider === "azure") {
    scope.subscription_id = f.subscriptionId.trim();
    scope.vault_urls = splitList(f.vaultUrls);
  }
  if (f.provider === "gcp") {
    scope.project_id = f.projectId.trim();
    scope.key_rings = splitList(f.keyRings);
  }
  if (f.provider === "vault") {
    scope.kv_mounts = splitList(f.kvMounts);
    scope.transit_mounts = splitList(f.transitMounts);
    scope.path_prefixes = splitList(f.pathPrefixes);
    if (f.maxSecrets.trim()) scope.max_secrets = Number(f.maxSecrets);
  }
  return {
    provider: f.provider,
    name: f.name.trim(),
    scope,
    ...(f.credentialRef ? { credential_ref: f.credentialRef } : {}),
    ...(f.cloudIdentity.trim() ? { cloud_identity: f.cloudIdentity.trim() } : {}),
    ...(f.endpointUrl.trim() ? { endpoint_url: f.endpointUrl.trim() } : {}),
    schedule_minutes: Number(f.schedule),
    enabled: f.enabled,
  };
}

function toRequest(s: CryptoSource, enabled: boolean): CryptoSourceRequest {
  return { ...buildRequest(initialForm(s)), enabled };
}

function formProblem(f: FormState): string {
  if (!f.name.trim()) return "Enter a name.";
  const n = Number(f.schedule);
  if (!Number.isInteger(n) || n < 15 || n > 10080)
    return "The schedule must be a whole number of minutes between 15 and 10080.";
  if (f.provider === "aws" && !f.credentialRef && !/^\d{12}$/.test(f.cloudIdentity.trim()))
    return "Using the hub's own identity needs the 12-digit AWS account id.";
  if (f.provider === "azure" && !f.subscriptionId.trim())
    return "Enter the subscription id.";
  if (f.provider === "gcp" && !f.projectId.trim()) return "Enter the project id.";
  if (f.provider === "vault" && !f.endpointUrl.trim())
    return "Enter the Vault or OpenBao server address.";
  if (
    f.provider === "vault" &&
    f.maxSecrets.trim() &&
    (!Number.isInteger(Number(f.maxSecrets)) || Number(f.maxSecrets) < 0)
  )
    return "The secret cap must be a whole number, or empty for the default.";
  if (f.provider !== "aws" && !f.credentialRef) return "Choose a credential.";
  return "";
}

function SourceDialog({
  source,
  onClose,
}: {
  source?: CryptoSource;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const creds = useQuery({ queryKey: ["credentials"], queryFn: api.credentials });
  const credentials = creds.data?.data?.items ?? [];
  const [f, setF] = useState<FormState>(() => initialForm(source));
  const [apiError, setApiError] = useState("");
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) =>
    setF((p) => ({ ...p, [k]: v }));

  const save = useMutation({
    mutationFn: () => {
      const body = buildRequest(f);
      return source?.id
        ? api.updateCryptoSource(source.id, body)
        : api.createCryptoSource(body);
    },
    onSuccess: () => {
      toast.success(source ? "Source updated" : "Source added");
      void qc.invalidateQueries({ queryKey: ["crypto-sources"] });
      void qc.invalidateQueries({ queryKey: ["crypto-summary"] });
      onClose();
    },
    onError: (e: Error) => setApiError(e.message),
  });

  const problem = formProblem(f);
  const toggleService = (svc: string) =>
    set(
      "services",
      f.services.includes(svc)
        ? f.services.filter((x) => x !== svc)
        : [...f.services, svc],
    );

  return (
    <Dialog
      open
      title={source ? `Edit ${source.name}` : "Add a cloud source"}
      description="Read-only access: the hub only makes list, describe and get-configuration calls."
      onClose={onClose}
      footer={
        <div className="flex justify-end gap-2">
          <Button tone="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="crypto-source-form"
            tone="primary"
            disabled={!!problem || save.isPending}
          >
            {source ? "Save source" : "Add source"}
          </Button>
        </div>
      }
    >
      <form
        id="crypto-source-form"
        className="grid grid-cols-1 gap-3 sm:grid-cols-2"
        onSubmit={(e) => {
          e.preventDefault();
          setApiError("");
          if (!problem) save.mutate();
        }}
      >
        <label className="block space-y-1 text-sm text-foreground">
          <span>Provider</span>
          <Select
            aria-label="Provider"
            value={f.provider}
            disabled={!!source}
            onChange={(e) =>
              setF({ ...initialForm(), provider: e.target.value as Provider, name: f.name, schedule: f.schedule })
            }
          >
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="vault">Vault or OpenBao</option>
          </Select>
        </label>
        <label className="block space-y-1 text-sm text-foreground">
          <span>Name</span>
          <Input
            aria-label="Name"
            value={f.name}
            onChange={(e) => set("name", e.target.value)}
          />
        </label>

        {f.provider === "aws" ? (
          <>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Regions (comma separated)</span>
              <Input
                aria-label="Regions"
                placeholder="us-east-1, eu-west-1"
                value={f.regions}
                onChange={(e) => set("regions", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>AWS account id</span>
              <Input
                aria-label="AWS account id"
                inputMode="numeric"
                placeholder="12 digits"
                value={f.cloudIdentity}
                onChange={(e) => set("cloudIdentity", e.target.value)}
              />
            </label>
          </>
        ) : null}
        {f.provider === "azure" ? (
          <>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Subscription id</span>
              <Input
                aria-label="Subscription id"
                value={f.subscriptionId}
                onChange={(e) => set("subscriptionId", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Vault URLs (optional, comma separated)</span>
              <Input
                aria-label="Vault URLs"
                value={f.vaultUrls}
                onChange={(e) => set("vaultUrls", e.target.value)}
              />
            </label>
          </>
        ) : null}
        {f.provider === "gcp" ? (
          <>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Project id</span>
              <Input
                aria-label="Project id"
                value={f.projectId}
                onChange={(e) => set("projectId", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Key rings (optional, comma separated)</span>
              <Input
                aria-label="Key rings"
                value={f.keyRings}
                onChange={(e) => set("keyRings", e.target.value)}
              />
            </label>
          </>
        ) : null}
        {f.provider === "vault" ? (
          <>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Server address (endpoint URL)</span>
              <Input
                aria-label="Server address"
                placeholder="https://vault.example.com:8200"
                value={f.endpointUrl}
                onChange={(e) => set("endpointUrl", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>KV v2 mounts (optional, comma separated)</span>
              <Input
                aria-label="KV mounts"
                placeholder="secret, apps"
                value={f.kvMounts}
                onChange={(e) => set("kvMounts", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Transit mounts (optional, comma separated)</span>
              <Input
                aria-label="Transit mounts"
                placeholder="transit"
                value={f.transitMounts}
                onChange={(e) => set("transitMounts", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Path prefixes (optional, comma separated)</span>
              <Input
                aria-label="Path prefixes"
                placeholder="prod/, shared/"
                value={f.pathPrefixes}
                onChange={(e) => set("pathPrefixes", e.target.value)}
              />
            </label>
            <label className="block space-y-1 text-sm text-foreground">
              <span>Most secrets to read (optional, default 10000)</span>
              <Input
                aria-label="Most secrets"
                inputMode="numeric"
                value={f.maxSecrets}
                onChange={(e) => set("maxSecrets", e.target.value)}
              />
            </label>
          </>
        ) : null}

        <label className="block space-y-1 text-sm text-foreground">
          <span>Credential</span>
          <Select
            aria-label="Credential"
            value={f.credentialRef}
            onChange={(e) => set("credentialRef", e.target.value)}
          >
            <option value="">
              {f.provider === "aws"
                ? "None: use the hub's own identity"
                : "Select a credential"}
            </option>
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </Select>
        </label>
        <label className="block space-y-1 text-sm text-foreground">
          <span>Refresh every (minutes, 15 to 10080)</span>
          <Input
            aria-label="Schedule minutes"
            type="number"
            min={15}
            max={10080}
            value={f.schedule}
            onChange={(e) => set("schedule", e.target.value)}
          />
        </label>

        <fieldset className="sm:col-span-2">
          <legend className="text-sm text-foreground">
            Services (none ticked means every default service; eks, keyvault_secrets, aks, secretmanager and gke are off unless ticked)
          </legend>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
            {SERVICES[f.provider].map((svc) => (
              <label key={svc} className="inline-flex items-center gap-1.5 text-sm">
                <input
                  type="checkbox"
                  checked={f.services.includes(svc)}
                  onChange={() => toggleService(svc)}
                />
                {svc}
              </label>
            ))}
          </div>
        </fieldset>

        {f.provider !== "vault" ? (
          <label className="block space-y-1 text-sm text-foreground sm:col-span-2">
            <span>Endpoint URL (advanced, optional)</span>
            <Input
              aria-label="Endpoint URL"
              value={f.endpointUrl}
              onChange={(e) => set("endpointUrl", e.target.value)}
            />
          </label>
        ) : null}
        <label className="inline-flex items-center gap-2 text-sm sm:col-span-2">
          <input
            type="checkbox"
            checked={f.enabled}
            onChange={(e) => set("enabled", e.target.checked)}
          />
          Enabled
        </label>

        {problem ? (
          <p className="text-xs text-muted-foreground sm:col-span-2">{problem}</p>
        ) : null}
        {apiError ? (
          <p role="alert" className="text-sm text-state-over sm:col-span-2">
            {apiError}
          </p>
        ) : null}
      </form>
    </Dialog>
  );
}

export default function CryptoSources() {
  const qc = useQueryClient();
  const authz = useAuthz();
  const canWrite = canWriteCryptoSources(authz.data?.role, authz.data?.scopes);
  const [editing, setEditing] = useState<CryptoSource | "new" | null>(null);
  const [deleting, setDeleting] = useState<CryptoSource | null>(null);
  const [deleteError, setDeleteError] = useState("");
  // Sources whose manual refresh is awaited, with the last_run_at they had
  // when the refresh began and whether a running state was seen since.
  const pending = useRef(new Map<string, { prev: string; seenRunning: boolean }>());

  const list = useQuery({
    queryKey: ["crypto-sources"],
    queryFn: api.cryptoSources,
    retry: false,
    refetchInterval: (q) =>
      pending.current.size > 0 || (q.state.data?.data ?? []).some((s) => s.running)
        ? POLL_MS
        : false,
  });
  const sources = useMemo(() => list.data?.data ?? [], [list.data]);

  useEffect(() => {
    for (const s of sources) {
      const p = pending.current.get(s.id ?? "");
      if (!p) continue;
      if (s.running) {
        p.seenRunning = true;
        continue;
      }
      if (p.seenRunning || (s.last_run_at ?? "") !== p.prev) {
        pending.current.delete(s.id ?? "");
        const st = sourceStatus(s);
        if (s.last_status === "failed") {
          toast.error(`${s.name}: refresh failed`);
        } else {
          toast.success(`${s.name}: refresh finished (${st.label})`);
        }
        void qc.invalidateQueries({ queryKey: ["crypto-summary"] });
        void qc.invalidateQueries({ queryKey: ["crypto-assets"] });
      }
    }
  }, [sources, qc]);

  const refresh = useMutation({
    mutationFn: (s: CryptoSource) => api.refreshCryptoSource(s.id ?? ""),
    onMutate: (s) => {
      pending.current.set(s.id ?? "", {
        prev: s.last_run_at ?? "",
        seenRunning: false,
      });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["crypto-sources"] }),
    onError: (e: Error, s) => {
      pending.current.delete(s.id ?? "");
      toast.error(e.message);
    },
  });

  const toggle = useMutation({
    mutationFn: (s: CryptoSource) =>
      api.updateCryptoSource(s.id ?? "", toRequest(s, !s.enabled)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["crypto-sources"] }),
    onError: (e: Error) => toast.error(e.message),
  });

  const remove = useMutation({
    mutationFn: (s: CryptoSource) => api.deleteCryptoSource(s.id ?? ""),
    onSuccess: () => {
      toast.success("Source deleted");
      setDeleting(null);
      void qc.invalidateQueries({ queryKey: ["crypto-sources"] });
      void qc.invalidateQueries({ queryKey: ["crypto-summary"] });
      void qc.invalidateQueries({ queryKey: ["crypto-assets"] });
    },
    onError: (e: Error) => setDeleteError(e.message),
  });

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Sources"
        description="The cloud accounts the hub reads keys and data-encryption settings from. Access is read-only."
        actions={
          <>
            <PreviewBadge />
            {canWrite ? (
              <Button tone="primary" onClick={() => setEditing("new")}>
                <Plus size={13} aria-hidden="true" />
                Add source
              </Button>
            ) : null}
          </>
        }
      />

      {list.isLoading ? (
        <StateMessage title="Loading" message="Fetching sources…" />
      ) : list.error ? (
        <CryptoError error={list.error} onRetry={() => list.refetch()} />
      ) : sources.length === 0 ? (
        <EmptyState
          title="Connect a cloud account"
          description="A source is a read-only connection to a cloud account (AWS, Azure or GCP). The hub makes list, describe and get-configuration calls only, so it can inventory keys and encryption settings but never change them."
          actionLabel={canWrite ? "Add source" : undefined}
          onAction={canWrite ? () => setEditing("new") : undefined}
        />
      ) : (
        <Panel title="Sources">
          <div className="overflow-x-auto" {...scrollableProps}>
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Crypto inventory sources</caption>
              <thead className="text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  {[
                    "Provider",
                    "Name",
                    "Scope",
                    "Status",
                    "Last run",
                    "Next run",
                    "Assets",
                    "Actions",
                  ].map((c) => (
                    <th key={c} scope="col" className="pb-2 pr-4">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sources.map((s) => {
                  const st = sourceStatus(s);
                  const busy = s.running || refresh.isPending;
                  return (
                    <tr key={s.id} className="border-t border-border align-top">
                      <td className="py-2 pr-4">{providerLabel(s.provider)}</td>
                      <td className="py-2 pr-4 font-medium text-foreground">
                        {s.name}
                        {s.cloud_identity ? (
                          <div className="font-mono text-xs font-normal text-muted-foreground">
                            {s.cloud_identity}
                          </div>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4 text-xs">{scopeSummary(s)}</td>
                      <td className="py-2 pr-4">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={st.tone}>{st.label}</Badge>
                          {s.enabled === false ? <Badge>Disabled</Badge> : null}
                        </div>
                        {s.last_error_class ? (
                          <div className="mt-1 max-w-xs text-xs text-foreground">
                            {errorClassText(s.last_error_class)}
                          </div>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4">
                        <span title={formatWhen(s.last_run_at)}>
                          {relativeTime(s.last_run_at)}
                        </span>
                      </td>
                      <td className="py-2 pr-4">
                        {s.enabled === false ? (
                          "Paused"
                        ) : (
                          <span title={formatWhen(s.next_run_at)}>
                            {relativeTime(s.next_run_at)}
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-4">{s.asset_count ?? 0}</td>
                      <td className="py-2">
                        {canWrite ? (
                          <div className="flex flex-wrap gap-2">
                            <Button
                              aria-label={`Refresh ${s.name} now`}
                              disabled={busy}
                              onClick={() => refresh.mutate(s)}
                            >
                              <RefreshCw
                                size={13}
                                aria-hidden="true"
                                className={s.running ? "animate-spin" : ""}
                              />
                              Refresh now
                            </Button>
                            {s.read_only ? null : (
                              <>
                                <Button
                                  aria-label={`Edit ${s.name}`}
                                  onClick={() => setEditing(s)}
                                >
                                  Edit
                                </Button>
                                <Button
                                  aria-label={`${s.enabled ? "Disable" : "Enable"} ${s.name}`}
                                  disabled={toggle.isPending}
                                  onClick={() => toggle.mutate(s)}
                                >
                                  {s.enabled ? "Disable" : "Enable"}
                                </Button>
                                <Button
                                  tone="danger"
                                  aria-label={`Delete ${s.name}`}
                                  onClick={() => {
                                    setDeleteError("");
                                    setDeleting(s);
                                  }}
                                >
                                  Delete
                                </Button>
                              </>
                            )}
                          </div>
                        ) : null}
                        {s.read_only ? (
                          <div className="mt-1 text-xs text-muted-foreground">
                            From the hub environment
                          </div>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {editing ? (
        <SourceDialog
          source={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
        />
      ) : null}

      <Dialog
        open={deleting !== null}
        title="Delete source"
        description={
          deleting
            ? `Delete ${deleting.name}? The inventory collected from this source (${deleting.asset_count ?? 0} assets, with their findings) is removed too. This cannot be undone.`
            : undefined
        }
        onClose={() => setDeleting(null)}
        size="sm"
      >
        {deleteError ? (
          <p role="alert" className="mb-3 text-sm text-state-over">
            {deleteError}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button tone="secondary" onClick={() => setDeleting(null)}>
            Cancel
          </Button>
          <Button
            tone="danger"
            disabled={remove.isPending}
            onClick={() => deleting && remove.mutate(deleting)}
          >
            Delete source
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { PageHeader } from "../components/PageHeader";
import { Button, Input, Panel, Select, StateMessage } from "../components/ui";
import { api, type CryptoPolicy } from "../lib/api";
import { useAuthz } from "../lib/auth";
import { POLICY_GROUPS, rangeError, type BoolKey, type NumberKey } from "../lib/cryptoPolicy";

// W41-08: the crypto policy decides which findings the crypto estate raises.
// Until now it was set through the API only.

const PROFILE_TEXT: Record<string, string> = {
  "nist-2030": "NIST 2030: RSA and ECC are deprecated after 2030 (NIST IR 8547)",
  "cnsa-2.0": "CNSA 2.0: the NSA suite for national security systems",
};

function PolicyForm({ policy, canEdit }: { policy: CryptoPolicy; canEdit: boolean }) {
  const qc = useQueryClient();
  const [profile, setProfile] = useState<string>(policy.profile ?? "nist-2030");
  const [numbers, setNumbers] = useState<Record<NumberKey, string>>(
    () =>
      Object.fromEntries(
        POLICY_GROUPS.flatMap((g) => g.numbers).map((f) => [f.key, String(policy[f.key] ?? "")]),
      ) as Record<NumberKey, string>,
  );
  const [bools, setBools] = useState<Record<BoolKey, boolean>>(
    () =>
      Object.fromEntries(
        POLICY_GROUPS.flatMap((g) => g.bools).map((f) => [f.key, policy[f.key] === true]),
      ) as Record<BoolKey, boolean>,
  );
  const errors = Object.fromEntries(
    POLICY_GROUPS.flatMap((g) => g.numbers).map((f) => [f.key, rangeError(f, numbers[f.key])]),
  ) as Record<NumberKey, string | null>;
  const invalid = Object.values(errors).some(Boolean);

  const save = useMutation({
    mutationFn: () =>
      api.updateCryptoPolicy({
        profile,
        ...Object.fromEntries(Object.entries(numbers).map(([k, v]) => [k, Number(v)])),
        ...bools,
      } as CryptoPolicy),
    onSuccess: async () => {
      toast.success("Policy saved. Findings follow it from the next refresh of each source.");
      await qc.invalidateQueries({ queryKey: ["crypto-policy"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const profiles = policy.profiles?.length ? policy.profiles : ["nist-2030", "cnsa-2.0"];

  return (
    <form
      className="space-y-6"
      onSubmit={(e) => {
        e.preventDefault();
        if (!invalid) save.mutate();
      }}
    >
      <Panel title="Algorithm profile" subtitle="Which algorithms and sizes count as weak or quantum-vulnerable.">
        <label className="block max-w-xl space-y-1 text-sm text-foreground">
          <span>Profile</span>
          <Select value={profile} onChange={(e) => setProfile(e.target.value)} disabled={!canEdit} aria-label="Profile">
            {profiles.map((p) => (
              <option key={p} value={p}>
                {PROFILE_TEXT[p] ?? p}
              </option>
            ))}
          </Select>
        </label>
      </Panel>
      {POLICY_GROUPS.map((g) => (
        <Panel key={g.title} title={g.title} subtitle={g.subtitle}>
          <div className="grid gap-4 md:grid-cols-2">
            {g.numbers.map((f) => {
              const id = `policy-${f.key}`;
              const err = errors[f.key];
              return (
                <div key={f.key} className="space-y-1 text-sm">
                  <label htmlFor={id} className="block text-foreground">
                    {f.label}
                  </label>
                  <Input
                    id={id}
                    inputMode="numeric"
                    value={numbers[f.key]}
                    onChange={(e) => setNumbers((n) => ({ ...n, [f.key]: e.target.value }))}
                    disabled={!canEdit}
                    aria-invalid={err ? true : undefined}
                    aria-describedby={`${id}-hint`}
                  />
                  <p id={`${id}-hint`} className={`text-xs ${err ? "text-state-over" : "text-muted-foreground"}`}>
                    {err ?? [f.hint, `${f.min.toLocaleString()} to ${f.max.toLocaleString()}.`].filter(Boolean).join(" ")}
                  </p>
                </div>
              );
            })}
          </div>
          {g.bools.length > 0 && (
            <div className="mt-4 space-y-2">
              {g.bools.map((f) => (
                <label key={f.key} className="flex items-start gap-2 text-sm text-foreground">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={bools[f.key]}
                    onChange={(e) => setBools((b) => ({ ...b, [f.key]: e.target.checked }))}
                    disabled={!canEdit}
                  />
                  <span>
                    {f.label}
                    {f.hint && <span className="block text-xs text-muted-foreground">{f.hint}</span>}
                  </span>
                </label>
              ))}
            </div>
          )}
        </Panel>
      ))}
      {canEdit ? (
        <div className="flex items-center gap-3">
          <Button tone="primary" type="submit" disabled={invalid || save.isPending}>
            {save.isPending ? "Saving…" : "Save policy"}
          </Button>
          {invalid && <span className="text-xs text-state-over">Fix the fields marked above.</span>}
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">Only an administrator can change the policy.</p>
      )}
    </form>
  );
}

export default function CryptoPolicyPage() {
  const authz = useAuthz();
  const q = useQuery({ queryKey: ["crypto-policy"], queryFn: api.cryptoPolicy, retry: false });
  const policy = q.data?.data;
  return (
    <div className="space-y-6 p-6">
      <PageHeader
        eyebrow="Crypto estate"
        title="Crypto policy"
        description="What counts as a finding across keys, secrets, hosts and Bluetooth. A change applies from the next refresh of each source; past findings are not rewritten."
      />
      {q.isLoading ? (
        <StateMessage title="Loading" message="Fetching the policy…" />
      ) : q.error || !policy ? (
        <StateMessage tone="error" title="Unavailable" message="Could not load the crypto policy." />
      ) : (
        <PolicyForm
          key={JSON.stringify(policy)}
          policy={policy}
          canEdit={authz.data?.role === "pki-admin"}
        />
      )}
    </div>
  );
}

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { PreviewBadge } from "../components/CryptoBadges";
import { Button, Input, Panel } from "../components/ui";
import {
  actionsApi,
  isPreviewProvider,
  type ActionLimits,
  type ActionSettings,
} from "../lib/actionsApi";

const LIMIT_FIELDS: { key: keyof ActionLimits; label: string }[] = [
  { key: "max_open_per_source", label: "Open proposals per source" },
  { key: "max_runs_per_day_per_source", label: "Runs per day per source" },
  { key: "observation_window_days", label: "Observation window (days)" },
  { key: "rollback_grace_hours", label: "Rollback grace (hours)" },
];

// SettingsPanel is shown to tenant admins only. The write credential is a
// reference (a name in the credential store), never a secret value.
export function ActionsSettingsPanel({ settings }: { settings: ActionSettings }) {
  const qc = useQueryClient();
  const [refs, setRefs] = useState<Record<string, string>>(() =>
    Object.fromEntries(settings.sources.map((s) => [s.source_id, s.write_credential_ref ?? ""])),
  );
  const save = useMutation({
    mutationFn: (patch: Parameters<typeof actionsApi.updateSettings>[0]) =>
      actionsApi.updateSettings(patch),
    onSuccess: async (r) => {
      toast.success(
        r.data?.pending_action_id
          ? "Change filed for a second approver"
          : "Settings saved",
      );
      await qc.invalidateQueries({ queryKey: ["action-settings"] });
      await qc.invalidateQueries({ queryKey: ["pending-actions"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  return (
    <Panel
      title="Settings"
      subtitle="Acting is off until an admin turns it on. Turning it on needs a second approver."
    >
      <div className="space-y-6">
        <div className="flex items-center gap-2 text-sm">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={settings.tenant_enabled}
              onChange={(e) => save.mutate({ tenant_enabled: e.target.checked })}
              disabled={save.isPending}
            />
            <span>Allow actions for this tenant</span>
          </label>
          <span className="text-xs text-muted-foreground">
            ({settings.tenant_enabled ? "currently on" : "currently off"})
          </span>
        </div>

        <div className="space-y-3">
          <h3 className="text-sm font-semibold">Sources</h3>
          {settings.sources.length === 0 ? (
            <p className="text-sm text-muted-foreground">No sources yet.</p>
          ) : null}
          {settings.sources.map((s) => (
            <div
              key={s.source_id}
              className="grid items-end gap-3 rounded-lg border border-border p-3 sm:grid-cols-[1fr_1fr_auto]"
            >
              <div className="space-y-1 text-sm">
                <p className="flex items-center gap-2 font-medium">
                  {s.name ?? s.source_id}
                  {isPreviewProvider(s.provider) ? <PreviewBadge /> : null}
                </p>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={s.enabled}
                    disabled={save.isPending}
                    onChange={(e) =>
                      save.mutate({
                        sources: [{ source_id: s.source_id, enabled: e.target.checked }],
                      })
                    }
                  />
                  <span>Allow actions on {s.name ?? s.source_id}</span>
                </label>
              </div>
              <label className="block text-sm">
                <span className="mb-1 block">
                  Write credential reference for {s.name ?? s.source_id}
                </span>
                <Input
                  value={refs[s.source_id] ?? ""}
                  placeholder="name of a stored credential"
                  autoComplete="off"
                  onChange={(e) =>
                    setRefs((r) => ({ ...r, [s.source_id]: e.target.value }))
                  }
                />
              </label>
              <Button
                disabled={save.isPending || (refs[s.source_id] ?? "") === (s.write_credential_ref ?? "")}
                onClick={() =>
                  save.mutate({
                    sources: [
                      { source_id: s.source_id, write_credential_ref: refs[s.source_id] ?? "" },
                    ],
                  })
                }
              >
                Save reference
              </Button>
            </div>
          ))}
        </div>

        <div className="space-y-3">
          <h3 className="text-sm font-semibold">Limits</h3>
          <p className="text-xs text-muted-foreground">
            Limits are fixed for this release and shown here for reference.
          </p>
          <dl className="grid gap-3 text-sm sm:grid-cols-2">
            {LIMIT_FIELDS.map((f) => (
              <div key={f.key}>
                <dt className="text-muted-foreground">{f.label}</dt>
                <dd className="font-medium">{settings.limits[f.key]}</dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </Panel>
  );
}

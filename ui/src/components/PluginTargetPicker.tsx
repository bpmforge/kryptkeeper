import { useQuery } from "@tanstack/react-query";
import { Select } from "./ui";
import { api } from "../lib/api";

// W38-02: a notify plugin is reached with channel "plugin" and target
// "<plugin_id>/<credential_id>". The hub checks both when the rule is saved
// (an enabled notify plugin, an api_token credential the principal can see);
// this picker only offers the ones that can pass.

function splitPluginTarget(target: string): { plugin: string; credential: string } {
  const i = target.indexOf("/");
  return i < 0 ? { plugin: target, credential: "" } : { plugin: target.slice(0, i), credential: target.slice(i + 1) };
}

function joinPluginTarget(plugin: string, credential: string): string {
  return plugin && credential ? `${plugin}/${credential}` : "";
}

export function PluginTargetPicker({
  value,
  onChange,
}: {
  value: string;
  onChange: (target: string) => void;
}) {
  const pluginsQ = useQuery({ queryKey: ["delivery-plugins"], queryFn: api.deliveryPlugins, retry: false });
  const credsQ = useQuery({ queryKey: ["credentials"], queryFn: api.credentials, retry: false });
  const notify = (pluginsQ.data?.data ?? []).filter((p) =>
    p.versions.some((v) => v.version === p.enabled_version && v.status === "enabled" && v.kind === "notify"),
  );
  const tokens = (credsQ.data?.data?.items ?? []).filter((c) => c.credential_type === "api_token");
  const { plugin, credential } = splitPluginTarget(value);
  return (
    <div className="space-y-2">
      <Select
        aria-label="Notify plugin"
        value={plugin}
        onChange={(e) => onChange(joinPluginTarget(e.target.value, credential) || `${e.target.value}/`)}
        required
      >
        <option value="">Select a notify plugin…</option>
        {notify.map((p) => (
          <option key={p.id} value={p.id}>
            {p.id}
          </option>
        ))}
      </Select>
      <Select
        aria-label="Plugin credential"
        value={credential}
        onChange={(e) => onChange(joinPluginTarget(plugin, e.target.value) || `${plugin}/`)}
        required
      >
        <option value="">Select its credential…</option>
        {tokens.map((c) => (
          <option key={c.id} value={c.id}>
            {c.name}
          </option>
        ))}
      </Select>
      {pluginsQ.isSuccess && notify.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          No notify plugin is enabled. Install one from the catalogue on Delivery Plugins.
        </p>
      ) : null}
      {credsQ.isError ? (
        <p className="text-xs text-muted-foreground">
          Credentials could not be listed (that needs an admin role).
        </p>
      ) : credsQ.isSuccess && tokens.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          No API token credential yet. Store one holding the plugin&apos;s credential fields as JSON (Target Setup or{" "}
          <code>POST /api/v1/credentials</code>).
        </p>
      ) : null}
    </div>
  );
}

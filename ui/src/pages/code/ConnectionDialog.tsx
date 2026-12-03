import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Button, Dialog, Input, Select } from "../../components/ui";
import { codeApi, type CodeConnection } from "./codeApi";
import {
  SCHEDULE_LABEL,
  buildRequest,
  formProblem,
  initialForm,
  providerLabel,
  type FormState,
  type Provider,
  type Schedule,
} from "./connectionForm";

const LABEL = "block space-y-1 text-sm text-foreground";

export function ConnectionDialog({
  connection,
  onClose,
}: {
  connection?: CodeConnection;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<FormState>(() => initialForm(connection));
  const [apiError, setApiError] = useState("");
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) =>
    setF((p) => ({ ...p, [k]: v }));

  const save = useMutation({
    mutationFn: () => {
      const body = buildRequest(f, connection);
      return connection?.id
        ? codeApi.updateConnection(connection.id, body)
        : codeApi.createConnection(body);
    },
    onSuccess: () => {
      toast.success(connection ? "Connection updated" : "Connection added");
      void qc.invalidateQueries({ queryKey: ["code-connections"] });
      void qc.invalidateQueries({ queryKey: ["code-connection"] });
      onClose();
    },
    // The server's message names a field, never a value; the token stays out of it.
    onError: (e: Error) => setApiError(e.message),
  });

  const problem = formProblem(f, connection);

  return (
    <Dialog
      open
      title={connection ? `Edit ${connection.name}` : "Add a Git connection"}
      description="Read-only access: the hub downloads one archive per repository and commit and never runs git."
      onClose={onClose}
      footer={
        <div className="flex justify-end gap-2">
          <Button tone="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="code-connection-form"
            tone="primary"
            disabled={!!problem || save.isPending}
          >
            {connection ? "Save connection" : "Add connection"}
          </Button>
        </div>
      }
    >
      <form
        id="code-connection-form"
        className="grid grid-cols-1 gap-3 sm:grid-cols-2"
        autoComplete="off"
        onSubmit={(e) => {
          e.preventDefault();
          setApiError("");
          if (!problem) save.mutate();
        }}
      >
        <label className={LABEL}>
          <span>Name</span>
          <Input
            aria-label="Name"
            value={f.name}
            onChange={(e) => set("name", e.target.value)}
          />
        </label>
        <label className={LABEL}>
          <span>Provider</span>
          <Select
            aria-label="Provider"
            value={f.provider}
            disabled={!!connection}
            onChange={(e) => set("provider", e.target.value as Provider)}
          >
            {(["github", "gitlab", "gitea"] as const).map((p) => (
              <option key={p} value={p}>
                {providerLabel(p)}
              </option>
            ))}
          </Select>
        </label>
        <label className={`${LABEL} sm:col-span-2`}>
          <span>
            Server address (https; needed for Gitea, and for self-hosted GitLab
            or GitHub Enterprise Server)
          </span>
          <Input
            aria-label="Server address"
            placeholder="https://git.example.com"
            value={f.baseUrl}
            onChange={(e) => set("baseUrl", e.target.value)}
          />
        </label>
        <label className={`${LABEL} sm:col-span-2`}>
          <span>
            {connection
              ? "New access token (leave empty to keep the stored one)"
              : "Read-only access token"}
          </span>
          <Input
            aria-label="Access token"
            type="password"
            autoComplete="new-password"
            spellCheck={false}
            value={f.token}
            onChange={(e) => set("token", e.target.value)}
          />
          <span className="block text-xs text-muted-foreground">
            Stored sealed and never shown again. Give it read access to
            repository contents only.
          </span>
        </label>
        <label className={`${LABEL} sm:col-span-2`}>
          <span>Owners (organisations, groups or users, comma separated)</span>
          <Input
            aria-label="Owners"
            placeholder="acme, platform-team"
            value={f.owners}
            onChange={(e) => set("owners", e.target.value)}
          />
        </label>
        <label className={LABEL}>
          <span>Include patterns (optional)</span>
          <Input
            aria-label="Include patterns"
            placeholder="service-*"
            value={f.include}
            onChange={(e) => set("include", e.target.value)}
          />
        </label>
        <label className={LABEL}>
          <span>Exclude patterns (optional)</span>
          <Input
            aria-label="Exclude patterns"
            placeholder="*-archive"
            value={f.exclude}
            onChange={(e) => set("exclude", e.target.value)}
          />
        </label>
        <label className="inline-flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={f.includeArchived}
            onChange={(e) => set("includeArchived", e.target.checked)}
          />
          Include archived repositories
        </label>
        <label className="inline-flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={f.includeForks}
            onChange={(e) => set("includeForks", e.target.checked)}
          />
          Include forks
        </label>
        <label className={LABEL}>
          <span>Most repositories</span>
          <Input
            aria-label="Most repositories"
            inputMode="numeric"
            value={f.maxRepos}
            onChange={(e) => set("maxRepos", e.target.value)}
          />
        </label>
        <label className={LABEL}>
          <span>Largest archive (MB)</span>
          <Input
            aria-label="Largest archive"
            inputMode="numeric"
            value={f.maxArchiveMb}
            onChange={(e) => set("maxArchiveMb", e.target.value)}
          />
        </label>
        <label className={LABEL}>
          <span>Schedule</span>
          <Select
            aria-label="Schedule"
            value={f.schedule}
            onChange={(e) => set("schedule", e.target.value as Schedule)}
          >
            {(["off", "daily", "weekly"] as const).map((s) => (
              <option key={s} value={s}>
                {SCHEDULE_LABEL[s]}
              </option>
            ))}
          </Select>
        </label>
        <label className={LABEL}>
          <span>Start hour (0 to 23, UTC)</span>
          <Input
            aria-label="Start hour"
            inputMode="numeric"
            disabled={f.schedule === "off"}
            value={f.scheduleHour}
            onChange={(e) => set("scheduleHour", e.target.value)}
          />
        </label>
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

import type { CodeConnection, CodeConnectionRequest } from "./codeApi";

export type Provider = "github" | "gitlab" | "gitea";
export type Schedule = "off" | "daily" | "weekly";

export const PROVIDER_LABEL: Record<string, string> = {
  github: "GitHub",
  gitlab: "GitLab",
  gitea: "Gitea",
};

export const providerLabel = (p?: string) => PROVIDER_LABEL[p ?? ""] ?? p ?? "";

export const SCHEDULE_LABEL: Record<string, string> = {
  off: "Off",
  daily: "Daily",
  weekly: "Weekly",
};

export const NOT_SUPPORTED_STATUS = 501;

// The token is held here only until the request is sent; it is never prefilled.
export type FormState = {
  name: string;
  provider: Provider;
  baseUrl: string;
  token: string;
  owners: string;
  include: string;
  exclude: string;
  includeArchived: boolean;
  includeForks: boolean;
  maxRepos: string;
  schedule: Schedule;
  scheduleHour: string;
  maxArchiveMb: string;
  enabled: boolean;
};

export const splitList = (v: string) =>
  v
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);

export function initialForm(c?: CodeConnection): FormState {
  return {
    name: c?.name ?? "",
    provider: c?.provider ?? "github",
    baseUrl: c?.base_url ?? "",
    token: "",
    owners: (c?.owners ?? []).join(", "),
    include: (c?.include ?? []).join(", "),
    exclude: (c?.exclude ?? []).join(", "),
    includeArchived: c?.include_archived ?? false,
    includeForks: c?.include_forks ?? false,
    maxRepos: String(c?.max_repos ?? 500),
    schedule: c?.schedule ?? "daily",
    scheduleHour: String(c?.schedule_hour ?? 2),
    maxArchiveMb: String(c?.max_archive_mb ?? 500),
    enabled: c?.enabled ?? true,
  };
}

const wholeNumber = (v: string, min: number, max: number) => {
  const n = Number(v);
  return v.trim() !== "" && Number.isInteger(n) && n >= min && n <= max;
};

export function formProblem(f: FormState, existing?: CodeConnection): string {
  if (!f.name.trim()) return "Enter a name.";
  if (splitList(f.owners).length === 0)
    return "Name at least one owner (an organisation, group or user). A connection never scans everything a token can see.";
  const url = f.baseUrl.trim();
  if (url && !/^https:\/\/\S+$/.test(url))
    return "The server address must be an https URL.";
  if (f.provider === "gitea" && !url)
    return "Gitea needs the https address of the server.";
  if (!existing && !f.token.trim()) return "Paste a read-only access token.";
  if (existing) {
    const moved =
      f.baseUrl.trim() !== (existing.base_url ?? "").trim();
    if (moved && !f.token.trim())
      return "Changing the server address needs a new token, so a stored token never follows a connection to another host.";
  }
  if (!wholeNumber(f.maxRepos, 1, 100000))
    return "The repository cap must be a whole number of at least 1.";
  if (!wholeNumber(f.scheduleHour, 0, 23))
    return "The start hour must be a whole number from 0 to 23.";
  if (!wholeNumber(f.maxArchiveMb, 1, 100000))
    return "The archive limit must be a whole number of megabytes.";
  return "";
}

export function buildRequest(
  f: FormState,
  existing?: CodeConnection,
): CodeConnectionRequest {
  const body: CodeConnectionRequest = {
    name: f.name.trim(),
    owners: splitList(f.owners),
    include: splitList(f.include),
    exclude: splitList(f.exclude),
    include_archived: f.includeArchived,
    include_forks: f.includeForks,
    max_repos: Number(f.maxRepos),
    schedule: f.schedule,
    schedule_hour: Number(f.scheduleHour),
    max_archive_mb: Number(f.maxArchiveMb),
    enabled: f.enabled,
  };
  // The provider cannot change on an existing connection (the form locks it).
  if (!existing) body.provider = f.provider;
  const url = f.baseUrl.trim();
  // Naming base_url on an update counts as moving the connection, which the
  // server only accepts together with a new token.
  if (existing ? url !== (existing.base_url ?? "").trim() : url) {
    body.base_url = url;
  }
  if (f.token.trim()) body.token = f.token.trim();
  return body;
}

// A toggle sends the stored settings back without a token.
export function toggleRequest(
  c: CodeConnection,
  enabled: boolean,
): CodeConnectionRequest {
  return { ...buildRequest(initialForm(c), c), enabled };
}

const JOB_ERROR_TEXT: Record<string, string> = {
  access_denied: "The provider refused the token",
  rate_limited: "The provider rate-limited the hub",
  not_found: "The repository or commit is gone",
  unreachable: "The hub could not reach the provider",
  timeout: "The provider took too long to answer",
  too_large: "The archive is larger than the connection's limit",
  scan_timeout: "The scan ran past its time limit",
  internal: "The job failed inside the hub",
};

export const jobErrorText = (c?: string) =>
  c ? (JOB_ERROR_TEXT[c] ?? c) : "";

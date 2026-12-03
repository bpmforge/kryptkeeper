import type { components } from "../../generated/api-types";
import { fetchJSON, queryString, type CryptoAsset } from "../../lib/api";

export type CodeRepositoryInfo = components["schemas"]["CodeRepository"];
export type CodeScanInfo = components["schemas"]["CodeScan"];
export type CodeConnection = components["schemas"]["CodeConnection"];
export type CodeConnectionRequest = components["schemas"]["CodeConnectionRequest"];
export type CodeConnectionTest = components["schemas"]["CodeConnectionTest"];
export type CodeScanJob = components["schemas"]["CodeScanJob"];
export type FailureCount = { error_class?: string; count?: number };
export type CodeJobsPage = {
  jobs?: CodeScanJob[];
  failures_by_class?: FailureCount[];
};

const JOBS_LIMIT = 100;
const conn = (id: string) => `/code/connections/${encodeURIComponent(id)}`;

// The asset list is capped here; the repository page says so when more exist.
export const FINDINGS_LIMIT = 500;

export const codeApi = {
  repositories: () =>
    fetchJSON<{ data?: CodeRepositoryInfo[] }>("/code/repositories"),
  repository: (id: string) =>
    fetchJSON<{ data?: CodeRepositoryInfo }>(
      `/code/repositories/${encodeURIComponent(id)}`,
    ),
  scans: (id: string) =>
    fetchJSON<{ data?: CodeScanInfo[] }>(
      `/code/repositories/${encodeURIComponent(id)}/scans`,
    ),
  findings: (id: string) =>
    fetchJSON<{ data?: { assets?: CryptoAsset[]; next_cursor?: string } }>(
      `/crypto/assets${queryString({ kind: "code_usage", source: id, limit: FINDINGS_LIMIT })}`,
    ),
  connections: () => fetchJSON<{ data?: CodeConnection[] }>("/code/connections"),
  connection: (id: string) =>
    fetchJSON<{ data?: CodeConnection }>(conn(id)),
  // The token travels in this body only; nothing here reads it back.
  createConnection: (body: CodeConnectionRequest) =>
    fetchJSON<{ data?: CodeConnection }>("/code/connections", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateConnection: (id: string, body: CodeConnectionRequest) =>
    fetchJSON<{ data?: CodeConnection }>(conn(id), {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteConnection: (id: string) =>
    fetchJSON<void>(conn(id), { method: "DELETE" }),
  testConnection: (id: string) =>
    fetchJSON<{ data?: CodeConnectionTest }>(`${conn(id)}/test`, {
      method: "POST",
    }),
  scanConnection: (id: string, repository?: string) =>
    fetchJSON<{ data?: { queued?: number; jobs?: CodeScanJob[] } }>(
      `${conn(id)}/scan`,
      {
        method: "POST",
        body: JSON.stringify(repository ? { repository } : {}),
      },
    ),
  jobs: (connection?: string) =>
    fetchJSON<{ data?: CodeJobsPage }>(
      `/code/jobs${queryString({ connection, limit: JOBS_LIMIT })}`,
    ),
};

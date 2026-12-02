import type { components } from "../../generated/api-types";
import { fetchJSON, queryString, type CryptoAsset } from "../../lib/api";

export type CodeRepositoryInfo = components["schemas"]["CodeRepository"];
export type CodeScanInfo = components["schemas"]["CodeScan"];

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
};

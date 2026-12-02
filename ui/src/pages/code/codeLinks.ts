// Only https: hosts become links; a path with dot segments gets no link
// because URL would resolve it out of the blob tree.
export function blobLink(
  webBase: string | undefined,
  commit: string | undefined,
  path: string | undefined,
  line?: number,
): string | null {
  if (!webBase || !commit || !path) return null;
  let u: URL;
  try {
    u = new URL(webBase);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password) return null;
  const segments = path.split("/").filter((s) => s !== "");
  if (segments.length === 0 || segments.some((s) => s === "." || s === "..")) {
    return null;
  }
  const marker = u.hostname === "gitlab.com" ? "/-/blob/" : "/blob/";
  u.search = "";
  u.pathname =
    u.pathname.replace(/\/+$/, "") +
    marker +
    encodeURIComponent(commit) +
    "/" +
    segments.map(encodeURIComponent).join("/");
  u.hash = Number.isInteger(line) && (line as number) > 0 ? `L${line}` : "";
  return u.protocol === "https:" ? u.toString() : null;
}

export const shortCommit = (c?: string) => (c ? c.slice(0, 7) : "");

export const codeRepoPath = (id: string) => `/code/${encodeURIComponent(id)}`;

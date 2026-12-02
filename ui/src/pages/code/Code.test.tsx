import { render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./codeApi", async (orig) => ({
  ...(await orig<typeof import("./codeApi")>()),
  codeApi: {
    repositories: vi.fn(),
    repository: vi.fn(),
    scans: vi.fn(),
    findings: vi.fn(),
  },
}));

import CodeRepositories from "./CodeRepositories";
import CodeRepository from "./CodeRepository";
import { codeApi } from "./codeApi";
import { blobLink } from "./codeLinks";

const repo = (over: Record<string, unknown> = {}) => ({
  id: "r1",
  repository: "github.com/acme/app",
  web_base: "https://github.com/acme/app",
  last_scan: {
    id: "s1",
    commit: "0123456789abcdef",
    ref: "main",
    default_branch: true,
    created_at: "2026-11-30T10:00:00Z",
    profile: "strict",
  },
  counts: { critical: 1, high: 2 },
  quantum_vulnerable: 4,
  profile_differs: false,
  ...over,
});

const finding = (over: Record<string, unknown> = {}) => ({
  id: "a1",
  kind: "code_usage",
  name: "src/a.go:12",
  algorithm: "RSA",
  attributes: {
    finding_code: "code.weak_hash",
    rule_id: "go.md5",
    severity: "high",
    path: "src/a.go",
    line: 12,
    commit: "0123456789abcdef",
  },
  ...over,
});

function renderAt(ui: React.ReactNode, path = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/code" element={<CodeRepositories />} />
          <Route path="/code/:id" element={ui} />
          <Route path="/" element={ui} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const detail = (r = repo(), assets: unknown[] = [finding()], scans: unknown[] = []) => {
  vi.mocked(codeApi.repository).mockResolvedValue({ data: r } as never);
  vi.mocked(codeApi.findings).mockResolvedValue({ data: { assets } } as never);
  vi.mocked(codeApi.scans).mockResolvedValue({ data: scans } as never);
};

beforeEach(() => vi.clearAllMocks());

describe("CodeRepositories", () => {
  it("lists repositories with Preview badge, short commit and chips", async () => {
    vi.mocked(codeApi.repositories).mockResolvedValue({
      data: [repo({ profile_differs: true, tenant_profile: "nist" })],
    } as never);
    renderAt(<CodeRepositories />, "/code");
    const table = await screen.findByRole("table");
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(within(table).getByText("0123456")).toBeInTheDocument();
    expect(within(table).getByText("1 critical")).toBeInTheDocument();
    expect(within(table).getByText("2 high")).toBeInTheDocument();
    expect(within(table).getByText("4")).toBeInTheDocument();
    expect(within(table).getByText(/Profile differs/)).toBeInTheDocument();
    expect(
      within(table).getByRole("link", { name: "github.com/acme/app" }),
    ).toHaveAttribute("href", "/code/r1");
  });

  it("renders a card list for phone width", async () => {
    vi.mocked(codeApi.repositories).mockResolvedValue({ data: [repo()] } as never);
    renderAt(<CodeRepositories />, "/code");
    const cards = await screen.findByTestId("code-repository-cards");
    expect(within(cards).getByText("1 critical")).toBeInTheDocument();
    expect(within(cards).getByText("0123456")).toBeInTheDocument();
  });

  it("explains how to upload when empty", async () => {
    vi.mocked(codeApi.repositories).mockResolvedValue({ data: [] } as never);
    renderAt(<CodeRepositories />, "/code");
    expect(await screen.findByText(/kryptkeeper-scan code \. --upload --hub URL/)).toBeInTheDocument();
    expect(screen.getByText(/KRYPTKEEPER_SCAN_API_KEY/)).toBeInTheDocument();
    expect(screen.getByText(/code-scanner/)).toBeInTheDocument();
    expect(screen.getByText("Preview")).toBeInTheDocument();
  });
});

describe("CodeRepository", () => {
  it("links findings to the GitHub blob at the commit and line", async () => {
    detail();
    renderAt(<CodeRepository />, "/code/r1");
    const link = await screen.findByRole("link", { name: "src/a.go:12" });
    expect(link).toHaveAttribute(
      "href",
      "https://github.com/acme/app/blob/0123456789abcdef/src/a.go#L12",
    );
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(screen.getByText("code.weak_hash")).toBeInTheDocument();
  });

  it("uses the GitLab blob form on gitlab.com", async () => {
    detail(repo({ web_base: "https://gitlab.com/acme/app" }));
    renderAt(<CodeRepository />, "/code/r1");
    expect(await screen.findByRole("link", { name: "src/a.go:12" })).toHaveAttribute(
      "href",
      "https://gitlab.com/acme/app/-/blob/0123456789abcdef/src/a.go#L12",
    );
  });

  it("shows plain text when web_base is absent", async () => {
    detail(repo({ web_base: "" }));
    renderAt(<CodeRepository />, "/code/r1");
    expect(await screen.findByText("src/a.go:12")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "src/a.go:12" })).toBeNull();
  });

  it("banners a committed key that matches a certificate", async () => {
    detail(repo(), [
      finding({
        attributes: {
          ...finding().attributes,
          severity: "critical",
          matched_certificate_ids: ["abc123"],
        },
      }),
    ]);
    renderAt(<CodeRepository />, "/code/r1");
    const banner = await screen.findByRole("alert");
    expect(banner).toHaveTextContent(
      "A private key committed in this repository matches a live certificate",
    );
    expect(within(banner).getByRole("link", { name: "abc123" })).toHaveAttribute(
      "href",
      "/certificates/abc123",
    );
  });

  it("lists default-branch scans and other refs separately", async () => {
    detail(repo(), [], [
      { id: "s1", commit: "aaaaaaa1", ref: "main", default_branch: true, findings_total: 3 },
      { id: "s2", commit: "bbbbbbb2", ref: "feature/x", default_branch: false, findings_total: 1 },
    ]);
    renderAt(<CodeRepository />, "/code/r1");
    const main = await screen.findByRole("list", { name: "Default-branch scans" });
    const other = screen.getByRole("list", { name: "Other refs" });
    expect(within(main).getByText("aaaaaaa")).toBeInTheDocument();
    expect(within(main).queryByText("bbbbbbb")).toBeNull();
    expect(within(other).getByText("bbbbbbb")).toBeInTheDocument();
  });
});

describe("blobLink", () => {
  it("renders only https hosts as links", () => {
    expect(blobLink("javascript:alert(1)", "abc1234", "a.go", 1)).toBeNull();
    expect(blobLink("http://github.com/a/b", "abc1234", "a.go", 1)).toBeNull();
    expect(blobLink("data:text/html,x", "abc1234", "a.go")).toBeNull();
    expect(blobLink("https://user:pw@github.com/a/b", "abc1234", "a.go")).toBeNull();
    expect(blobLink("https://github.com/a/b", "abc1234", "../x")).toBeNull();
    expect(blobLink("https://github.com/a/b/", "abc1234", "a b.go")).toBe(
      "https://github.com/a/b/blob/abc1234/a%20b.go",
    );
  });
});

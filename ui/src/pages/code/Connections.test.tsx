import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../../lib/auth", async (orig) => ({
  ...(await orig<typeof import("../../lib/auth")>()),
  useAuthz: () => ({ data: { role: "pki-admin", scopes: [] } }),
}));
vi.mock("./codeApi", async (orig) => ({
  ...(await orig<typeof import("./codeApi")>()),
  codeApi: {
    repositories: vi.fn(),
    repository: vi.fn(),
    scans: vi.fn(),
    findings: vi.fn(),
    connections: vi.fn(),
    connection: vi.fn(),
    createConnection: vi.fn(),
    updateConnection: vi.fn(),
    deleteConnection: vi.fn(),
    testConnection: vi.fn(),
    scanConnection: vi.fn(),
    jobs: vi.fn(),
  },
}));

import CodeRepositories from "./CodeRepositories";
import CodeRepository from "./CodeRepository";
import ConnectionsTab from "./ConnectionsTab";
import { codeApi } from "./codeApi";
import { Route, Routes } from "react-router-dom";
import { toast } from "sonner";

const conn = (over: Record<string, unknown> = {}) => ({
  id: "c1",
  name: "acme-github",
  provider: "github",
  owners: ["acme"],
  include: [],
  exclude: [],
  include_archived: false,
  include_forks: false,
  max_repos: 500,
  schedule: "daily",
  schedule_hour: 3,
  max_archive_mb: 500,
  enabled: true,
  repository_count: 7,
  not_visible_count: 1,
  last_listing_at: "2026-12-01T10:00:00Z",
  ...over,
});

const job = (over: Record<string, unknown> = {}) => ({
  id: "j1",
  connection_id: "c1",
  repository: "acme/app",
  commit: "0123456789abcdef",
  status: "ok",
  files: 120,
  findings: 5,
  skipped_links: 1,
  skipped_large: 2,
  queued_at: "2026-12-01T10:00:00Z",
  ...over,
});

function wrap(ui: React.ReactNode, path = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const notSupported = () =>
  Object.assign(new Error("scheduled scans are off"), { status: 501 });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(codeApi.connections).mockResolvedValue({ data: [conn()] } as never);
  vi.mocked(codeApi.jobs).mockResolvedValue({
    data: { jobs: [job()], failures_by_class: [] },
  } as never);
});

describe("Connections tab", () => {
  it("opens from the Code page with a Preview badge", async () => {
    vi.mocked(codeApi.repositories).mockResolvedValue({ data: [] } as never);
    wrap(<CodeRepositories />);
    await userEvent.click(screen.getByRole("tab", { name: "Connections" }));
    expect(
      await screen.findByRole("table", { name: "Git connections" }),
    ).toHaveTextContent("acme-github");
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(screen.getByText("Daily at 03:00")).toBeInTheDocument();
    expect(screen.getByText("1 not visible")).toBeInTheDocument();
  });

  it("explains the setting and the restart when the feature is off", async () => {
    vi.mocked(codeApi.connections).mockRejectedValue(notSupported());
    wrap(<ConnectionsTab />);
    expect(
      await screen.findByText("Scheduled code scans are off"),
    ).toBeInTheDocument();
    expect(screen.getByText(/code_scan\.scheduled\.enabled/)).toBeInTheDocument();
    expect(screen.getByText(/restart the hub/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add connection" })).toBeNull();
    expect(codeApi.jobs).not.toHaveBeenCalled();
  });

  it("shows an empty state that offers to add", async () => {
    vi.mocked(codeApi.connections).mockResolvedValue({ data: [] } as never);
    wrap(<ConnectionsTab />);
    expect(
      await screen.findByText("Connect GitHub, GitLab or Gitea"),
    ).toBeInTheDocument();
  });

  it("shows another failure with a retry", async () => {
    vi.mocked(codeApi.connections).mockRejectedValue(
      Object.assign(new Error("boom"), { status: 500 }),
    );
    wrap(<ConnectionsTab />);
    expect(await screen.findByText("boom")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("adds a connection with a write-only token field", async () => {
    vi.mocked(codeApi.connections).mockResolvedValue({ data: [] } as never);
    vi.mocked(codeApi.createConnection).mockResolvedValue({ data: conn() } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(
      (await screen.findAllByRole("button", { name: "Add connection" }))[0],
    );
    const token = screen.getByLabelText("Access token");
    expect(token).toHaveAttribute("type", "password");
    expect(token).toHaveValue("");
    await userEvent.type(screen.getByLabelText("Name"), "acme-github");
    await userEvent.type(screen.getByLabelText("Owners"), "acme, platform");
    await userEvent.type(token, "ghp_fake_value");
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Add connection" }),
    );
    await waitFor(() => expect(codeApi.createConnection).toHaveBeenCalled());
    const body = vi.mocked(codeApi.createConnection).mock.calls[0][0];
    expect(body).toMatchObject({
      name: "acme-github",
      provider: "github",
      owners: ["acme", "platform"],
      schedule: "daily",
      max_repos: 500,
      max_archive_mb: 500,
      include_archived: false,
      include_forks: false,
      token: "ghp_fake_value",
    });
    expect(document.body.textContent).not.toContain("ghp_fake_value");
    expect(vi.mocked(toast.success).mock.calls.flat().join(" ")).not.toContain(
      "ghp_fake_value",
    );
  });

  it("blocks a save without owners and a Gitea one without a server address", async () => {
    vi.mocked(codeApi.connections).mockResolvedValue({ data: [] } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(
      (await screen.findAllByRole("button", { name: "Add connection" }))[0],
    );
    await userEvent.type(screen.getByLabelText("Name"), "x");
    await userEvent.type(screen.getByLabelText("Access token"), "t");
    expect(screen.getByText(/Name at least one owner/)).toBeInTheDocument();
    const submit = () =>
      within(screen.getByRole("dialog")).getByRole("button", { name: "Add connection" });
    expect(submit()).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Owners"), "acme");
    await userEvent.selectOptions(screen.getByLabelText("Provider"), "gitea");
    expect(screen.getByText(/Gitea needs the https address/)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Server address"), "https://git.example.com");
    expect(submit()).toBeEnabled();
  });

  it("edits without echoing or resending the stored token", async () => {
    vi.mocked(codeApi.updateConnection).mockResolvedValue({ data: conn() } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit acme-github" }));
    expect(screen.getByLabelText("Access token")).toHaveValue("");
    expect(screen.getByLabelText("Provider")).toBeDisabled();
    await userEvent.selectOptions(screen.getByLabelText("Schedule"), "weekly");
    await userEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(codeApi.updateConnection).toHaveBeenCalled());
    const [id, body] = vi.mocked(codeApi.updateConnection).mock.calls[0];
    expect(id).toBe("c1");
    expect(body.schedule).toBe("weekly");
    expect(body).not.toHaveProperty("token");
    expect(body).not.toHaveProperty("base_url");
    expect(body).not.toHaveProperty("provider");
  });

  it("asks for a new token when the server address changes", async () => {
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit acme-github" }));
    await userEvent.type(screen.getByLabelText("Server address"), "https://ghe.example.com");
    expect(screen.getByText(/needs a new token/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save connection" })).toBeDisabled();
  });

  it("tests a connection and shows the matched count and the write warning", async () => {
    vi.mocked(codeApi.testConnection).mockResolvedValue({
      data: {
        ok: true,
        matched: 7,
        write_known: true,
        token_can_write: true,
        owners: [{ owner: "acme", listed: 9, matched: 7 }],
        warnings: [{ code: "code.connection_token_can_write", message: "x" }],
      },
    } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Test acme-github" }));
    const result = await screen.findByRole("region", {
      name: "Test result for acme-github",
    });
    expect(result).toHaveTextContent("7 repositories match");
    expect(within(result).getByText("acme: 7 of 9 match")).toBeInTheDocument();
    expect(result).toHaveTextContent("code.connection_token_can_write");
    expect(result).toHaveTextContent("This token can write to repositories.");
  });

  it("says the scope is unverified, not that the token can write, when the provider cannot tell", async () => {
    vi.mocked(codeApi.testConnection).mockResolvedValue({
      data: {
        ok: true,
        matched: 1,
        write_known: false,
        token_can_write: false,
        warnings: [{ code: "code.connection_token_scope_unverified", message: "x" }],
      },
    } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Test acme-github" }));
    expect(await screen.findByText(/does not report this token's scope/)).toBeInTheDocument();
    expect(screen.queryByText(/can write to repositories/)).not.toBeInTheDocument();
  });

  it("reports a failed test by class, never provider text", async () => {
    vi.mocked(codeApi.testConnection).mockResolvedValue({
      data: { ok: false, error_class: "access_denied" },
    } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Test acme-github" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("access_denied");
  });

  it("lists the matched repositories of a connection", async () => {
    vi.mocked(codeApi.connection).mockResolvedValue({
      data: conn({
        repositories: [
          {
            repository: "acme/app",
            default_branch: "main",
            last_scheduled_at: "2026-12-01T10:00:00Z",
            last_scheduled_commit: "0123456789abcdef",
          },
          { repository: "acme/gone", not_visible: true },
        ],
      }),
    } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Show repositories of acme-github" }),
    );
    const t = await screen.findByRole("table", { name: "Matched repositories" });
    expect(within(t).getByText("acme/app")).toBeInTheDocument();
    expect(within(t).getByText("Not visible to the token")).toBeInTheDocument();
    expect(within(t).getByText("0123456")).toBeInTheDocument();
  });

  it("queues a scan now", async () => {
    vi.mocked(codeApi.scanConnection).mockResolvedValue({
      data: { queued: 7, jobs: [] },
    } as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Scan acme-github now" }));
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith("acme-github: 7 scans queued"),
    );
    expect(codeApi.scanConnection).toHaveBeenCalledWith("c1");
  });

  it("explains a scheduler that is not running when Scan now is refused", async () => {
    vi.mocked(codeApi.scanConnection).mockRejectedValue(notSupported());
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Scan acme-github now" }));
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        expect.stringContaining("code_scan.scheduled.enabled"),
      ),
    );
  });

  it("removes only after a confirmation", async () => {
    vi.mocked(codeApi.deleteConnection).mockResolvedValue(undefined as never);
    wrap(<ConnectionsTab />);
    await userEvent.click(await screen.findByRole("button", { name: "Remove acme-github" }));
    expect(codeApi.deleteConnection).not.toHaveBeenCalled();
    expect(screen.getByText(/This cannot be undone/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Remove connection" }));
    await waitFor(() => expect(codeApi.deleteConnection).toHaveBeenCalledWith("c1"));
  });

  it("shows job history with commit, counts and failures grouped by class", async () => {
    vi.mocked(codeApi.jobs).mockResolvedValue({
      data: {
        jobs: [
          job(),
          job({ id: "j2", repository: "acme/big", status: "failed", error_class: "too_large", commit: "", files: 7, findings: 0, skipped_links: 0, skipped_large: 0 }),
        ],
        failures_by_class: [
          { error_class: "too_large", count: 3 },
          { error_class: "access_denied", count: 1 },
        ],
      },
    } as never);
    wrap(<ConnectionsTab />);
    const table = await screen.findByRole("table", { name: "Scheduled scan jobs" });
    expect(within(table).getByText("0123456")).toBeInTheDocument();
    expect(within(table).getByText("120")).toBeInTheDocument();
    expect(within(table).getByText("3")).toBeInTheDocument();
    expect(within(table).getByText("failed")).toBeInTheDocument();
    const groups = screen.getByRole("region", { name: "Failures by class" });
    expect(within(groups).getByText("too_large: 3")).toBeInTheDocument();
    expect(within(groups).getByText("access_denied: 1")).toBeInTheDocument();
  });

  it("shows a connection-level listing failure as a failed row in the class view", async () => {
    vi.mocked(codeApi.jobs).mockResolvedValue({
      data: {
        jobs: [job({ id: "j9", repository: "", status: "failed", error_class: "access_denied", commit: "", files: 0, findings: 0 })],
        failures_by_class: [{ error_class: "access_denied", count: 1 }],
      },
    } as never);
    wrap(<ConnectionsTab />);
    const table = await screen.findByRole("table", { name: "Scheduled scan jobs" });
    expect(within(table).getByText("Whole connection (listing)")).toBeInTheDocument();
    const groups = screen.getByRole("region", { name: "Failures by class" });
    expect(within(groups).getByText("access_denied: 1")).toBeInTheDocument();
  });

  it("says so when no job has run", async () => {
    vi.mocked(codeApi.jobs).mockResolvedValue({ data: { jobs: [] } } as never);
    wrap(<ConnectionsTab />);
    expect(await screen.findByText("No scheduled scan has run yet.")).toBeInTheDocument();
  });
});

describe("repository scan mode", () => {
  const repo = (over: Record<string, unknown> = {}) => ({
    id: "r1",
    repository: "github.com/acme/app",
    counts: {},
    ...over,
  });

  it("shows upload, scheduled and both with the time of each", async () => {
    vi.mocked(codeApi.repositories).mockResolvedValue({
      data: [
        repo({ id: "a", repository: "h/o/up", scan_mode: "upload", last_upload: "2026-12-01T10:00:00Z" }),
        repo({ id: "b", repository: "h/o/sch", scan_mode: "scheduled", last_scheduled: "2026-12-01T09:00:00Z" }),
        repo({
          id: "c",
          repository: "h/o/both",
          scan_mode: "both",
          last_upload: "2026-12-01T10:00:00Z",
          last_scheduled: "2026-11-30T09:00:00Z",
        }),
      ],
    } as never);
    wrap(<CodeRepositories />);
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Upload")).toBeInTheDocument();
    expect(within(table).getByText("Scheduled")).toBeInTheDocument();
    expect(within(table).getByText("Upload and scheduled")).toBeInTheDocument();
    expect(within(table).getAllByText(/Last upload/)).toHaveLength(2);
    expect(within(table).getAllByText(/Last scheduled/)).toHaveLength(2);
  });

  it("shows the mode on the repository page", async () => {
    vi.mocked(codeApi.repository).mockResolvedValue({
      data: repo({ scan_mode: "both", connection_id: "c1", last_upload: "2026-12-01T10:00:00Z" }),
    } as never);
    vi.mocked(codeApi.findings).mockResolvedValue({ data: { assets: [] } } as never);
    vi.mocked(codeApi.scans).mockResolvedValue({ data: [] } as never);
    wrap(
      <Routes>
        <Route path="/code/:id" element={<CodeRepository />} />
      </Routes>,
      "/code/r1",
    );
    expect(await screen.findByText("Upload and scheduled")).toBeInTheDocument();
    expect(screen.getByText(/Last scheduled/)).toHaveTextContent("never");
  });
});

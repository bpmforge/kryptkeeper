import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    accessAccounts: vi.fn(),
    accessAccount: vi.fn(),
    authzCheck: vi.fn(),
    setCredentialBootstrap: vi.fn(),
    retireCredentialBootstrap: vi.fn(),
    confirmCredentialSourceDisabled: vi.fn(),
  },
}));

import AutomationAccounts from "../pages/AutomationAccounts";
import AutomationAccountDetail from "../pages/AutomationAccountDetail";
import { api } from "../lib/api";

const row = (over: Record<string, unknown> = {}) => ({
  credential_id: "c1",
  name: "deploy-root",
  type: "ssh",
  source: "local",
  privileged: true,
  host_count: 3,
  connector_count: 0,
  crypto_source_count: 0,
  item_count: 7,
  top_privilege_class: "root",
  secret_changed_at: "2026-01-01T00:00:00Z",
  secret_changed_approx: true,
  findings: ["account.standing_superuser"],
  ...over,
});

const detail = (over: Record<string, unknown> = {}) => ({
  credential_id: "c1",
  name: "deploy-root",
  type: "ssh",
  tenant: "t",
  source: "local",
  privileged: true,
  hosts: [
    {
      target_id: "t1",
      target_name: "web-1",
      host: "10.0.0.1",
      platform: "linux",
      privilege_class: "sudo_all",
      items: [{ type: "certificate", id: "x", label: "web cert" }],
    },
  ],
  connectors: [
    { kind: "itsm", id: "i1", name: "ServiceNow", purpose: "ticketing" },
  ],
  crypto_sources: [],
  item_count: 1,
  findings: [],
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
const renderDetail = () =>
  wrap(
    <Routes>
      <Route
        path="/automation-accounts/:id"
        element={<AutomationAccountDetail />}
      />
    </Routes>,
    "/automation-accounts/c1",
  );
const role = (r: string) =>
  vi.mocked(api.authzCheck).mockResolvedValue({ role: r, scopes: [] } as never);

beforeEach(() => {
  vi.clearAllMocks();
  role("pki-admin");
  vi.mocked(api.accessAccounts).mockResolvedValue({
    data: {
      accounts: [
        row(),
        row({
          credential_id: "c2",
          name: "scan-ro",
          top_privilege_class: "scoped",
          findings: [],
        }),
      ],
    },
  } as never);
  vi.mocked(api.accessAccount).mockResolvedValue({ data: detail() } as never);
});

describe("Automation accounts list", () => {
  it("has the Preview badge and the columns", async () => {
    wrap(<AutomationAccounts />);
    expect(await screen.findByText("Preview")).toBeInTheDocument();
    const t = await screen.findByRole("table", { name: "Automation accounts" });
    expect(within(t).getByText("Secret age")).toBeInTheDocument();
    expect(
      within(t).getAllByText(/^about \d+ days? old$|^about today$/),
    ).toHaveLength(2);
    expect(within(t).getByText("Root")).toBeInTheDocument();
  });

  it("filters by finding code", async () => {
    wrap(<AutomationAccounts />);
    await screen.findByText("scan-ro");
    await userEvent.selectOptions(
      screen.getByLabelText("Filter by finding"),
      "account.standing_superuser",
    );
    expect(screen.queryByText("scan-ro")).toBeNull();
    expect(screen.getByText("deploy-root")).toBeInTheDocument();
  });
});

describe("Automation account detail", () => {
  it("shows hosts with per-host class and connectors", async () => {
    renderDetail();
    expect(await screen.findByText("web-1")).toBeInTheDocument();
    expect(screen.getByText("Sudo (all commands)")).toBeInTheDocument();
    expect(screen.getByText("ServiceNow")).toBeInTheDocument();
  });

  it("hides the bootstrap controls from a non-admin", async () => {
    role("pki-viewer");
    renderDetail();
    await screen.findByText("web-1");
    await waitFor(() => expect(api.authzCheck).toHaveBeenCalled());
    expect(screen.queryByText("Mark as bootstrap")).toBeNull();
    expect(screen.queryByRole("button", { name: /bootstrap/i })).toBeNull();
  });

  it("marks a bootstrap only after the confirm dialog", async () => {
    vi.mocked(api.setCredentialBootstrap).mockResolvedValue({} as never);
    renderDetail();
    await userEvent.click(
      await screen.findByRole("button", { name: "Mark as bootstrap" }),
    );
    expect(api.setCredentialBootstrap).not.toHaveBeenCalled();
    const dlg = await screen.findByRole("dialog");
    await userEvent.clear(within(dlg).getByLabelText("Days"));
    await userEvent.type(within(dlg).getByLabelText("Days"), "10");
    await userEvent.click(
      within(dlg).getByRole("button", { name: "Mark as bootstrap" }),
    );
    await waitFor(() =>
      expect(api.setCredentialBootstrap).toHaveBeenCalledWith("c1", 10),
    );
  });

  it("offers extend and removal while a bootstrap is active", async () => {
    vi.mocked(api.accessAccount).mockResolvedValue({
      data: detail({
        bootstrap_state: "active",
        bootstrap_expires_at: new Date(
          Date.now() + 3 * 86_400_000,
        ).toISOString(),
      }),
    } as never);
    vi.mocked(api.retireCredentialBootstrap).mockResolvedValue({} as never);
    renderDetail();
    expect(
      await screen.findByText(/Bootstrap, \d days? left/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Extend" })).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "Remove Kryptkeeper's copy now" }),
    );
    expect(api.retireCredentialBootstrap).not.toHaveBeenCalled();
    const dlg = await screen.findByRole("dialog");
    await userEvent.click(
      within(dlg).getByRole("button", { name: "Remove the copy now" }),
    );
    await waitFor(() =>
      expect(api.retireCredentialBootstrap).toHaveBeenCalledWith("c1"),
    );
  });

  it("confirms disabled at source with a note once expired", async () => {
    vi.mocked(api.accessAccount).mockResolvedValue({
      data: detail({ bootstrap_state: "expired" }),
    } as never);
    vi.mocked(api.confirmCredentialSourceDisabled).mockResolvedValue(
      {} as never,
    );
    renderDetail();
    await userEvent.click(
      await screen.findByRole("button", { name: "Confirm disabled at source" }),
    );
    const dlg = await screen.findByRole("dialog");
    await userEvent.type(within(dlg).getByLabelText(/Note/), "disabled in AD");
    await userEvent.click(
      within(dlg).getByRole("button", { name: "Confirm disabled" }),
    );
    await waitFor(() =>
      expect(api.confirmCredentialSourceDisabled).toHaveBeenCalledWith(
        "c1",
        "disabled in AD",
      ),
    );
  });
});

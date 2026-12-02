import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    privilegePlans: vi.fn(),
    privilegePlan: vi.fn(),
    createPrivilegePlan: vi.fn(),
    privilegePlanExport: vi.fn(),
    itemAccess: vi.fn(),
  },
}));

import PrivilegePlan from "../pages/PrivilegePlan";
import { AccessTab } from "../components/AccessTab";
import { api } from "../lib/api";

const SHA = "0123456789abcdef".repeat(4);
const summary = {
  accounts: 2,
  hosts: 1,
  standing_superuser: 1,
  hosts_losing_root: 1,
  items_covered: 3,
  removals: [],
};
const record = {
  id: "p1",
  tenant: "t",
  created_by: "alice",
  created_at: "2026-12-01T10:00:00Z",
  plan_version: 1,
  sha256: SHA,
  status: "draft",
  summary,
};
const full = {
  ...record,
  plan: {
    plan_version: 1,
    tenant: "t",
    generated_at: "2026-12-01T10:00:00Z",
    summary,
    connectors: [],
    cloud_sources: [],
    hosts: [
      {
        target_id: "t1",
        target_name: "web-1",
        platform: "linux",
        current_credential_id: "c1",
        current_class: "root",
        proposed_account: "kk-deploy",
        proposed_class: "sudo_limited",
        items: [{ type: "certificate", id: "x", label: "web cert" }],
        commands: [{ purpose: "grant", text: "echo 'kk ALL=(root) /bin/cp' | sudo tee /etc/sudoers.d/kk" }],
        removes: ["root login by key"],
        guidance: ["Test on a spare host first"],
        not_lab_proven: true,
      },
    ],
  },
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <PrivilegePlan />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.privilegePlans).mockResolvedValue({ data: { plans: [record] } } as never);
  vi.mocked(api.privilegePlan).mockResolvedValue({ data: full } as never);
  vi.mocked(api.privilegePlanExport).mockResolvedValue(undefined);
});

describe("Privilege plan", () => {
  it("shows the report-only banner and Preview badge", async () => {
    renderPage();
    expect(
      await screen.findByText(/Report only: Kryptkeeper 1\.5 never applies this plan/),
    ).toBeInTheDocument();
    expect(screen.getByText("Preview")).toBeInTheDocument();
  });

  it("lists snapshots with a short hash", async () => {
    renderPage();
    const t = await screen.findByRole("table", { name: "Privilege plan snapshots" });
    expect(within(t).getByText("alice")).toBeInTheDocument();
    expect(within(t).getByText(SHA.slice(0, 12))).toBeInTheDocument();
    expect(within(t).queryByText(SHA)).toBeNull();
  });

  it("views a snapshot by host with commands and the not lab-proven tag", async () => {
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "View plan p1" }));
    expect(await screen.findByText("web-1")).toBeInTheDocument();
    expect(screen.getByText("Not lab-proven")).toBeInTheDocument();
    expect(screen.getByText(/sudo tee \/etc\/sudoers\.d\/kk/)).toBeInTheDocument();
    expect(screen.getByText("root login by key")).toBeInTheDocument();
    expect(screen.getByText("Test on a spare host first")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy command" })).toBeInTheDocument();
  });

  it("exports JSON, CSV and Markdown", async () => {
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "View plan p1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Export CSV" }));
    await userEvent.click(screen.getByRole("button", { name: "Export Markdown" }));
    await userEvent.click(screen.getByRole("button", { name: "Export JSON" }));
    expect(vi.mocked(api.privilegePlanExport).mock.calls).toEqual([
      ["p1", "csv"],
      ["p1", "md"],
      ["p1", "json"],
    ]);
  });

  it("generates a plan and opens the new snapshot", async () => {
    vi.mocked(api.createPrivilegePlan).mockResolvedValue({ data: record } as never);
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Generate plan" }));
    await waitFor(() => expect(api.createPrivilegePlan).toHaveBeenCalled());
    await waitFor(() => expect(api.privilegePlan).toHaveBeenCalledWith("p1"));
  });
});

describe("Access tab", () => {
  it("lists accounts with class and roles with user counts", async () => {
    vi.mocked(api.itemAccess).mockResolvedValue({
      data: {
        item: { type: "certificate", id: "fp", label: "web cert" },
        accounts: [{ credential_id: "c1", name: "deploy-root", privilege_class: "root" }],
        roles: [{ role: "pki-admin", permissions: [], user_count: 3 }],
      },
    } as never);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <AccessTab type="certificate" id="fp" />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("deploy-root")).toBeInTheDocument();
    expect(screen.getByText("Root")).toBeInTheDocument();
    expect(screen.getByText("pki-admin")).toBeInTheDocument();
    expect(screen.getByText(/3 users/)).toBeInTheDocument();
    expect(api.itemAccess).toHaveBeenCalledWith("certificate", "fp");
  });
});

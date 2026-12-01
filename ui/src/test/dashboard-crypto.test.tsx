import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: {
    dashboardSummary: vi.fn(),
    cas: vi.fn(),
    auditList: vi.fn(),
    cryptoPosture: vi.fn(),
    cryptoSummary: vi.fn(),
    executiveSummaryPdfUrl: () => "/api/v1/reports/executive-summary?format=pdf",
  },
}));

import Dashboard from "../pages/Dashboard";
import { api } from "../lib/api";

function renderDashboard() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.mocked(api.dashboardSummary).mockResolvedValue({
    data: {
      certificates: { total: 1, expiring_30_days: 0, expired: 0, managed: 1, external: 0, unmanaged: 0 },
      discovery: { discovered_endpoints: 0, risky_endpoints: 0 },
      notifications: { pending_notifications: 0 },
    },
  } as never);
  vi.mocked(api.cas).mockResolvedValue({ data: [{ id: "ca-1", name: "Root CA", type: "root" }] } as never);
  vi.mocked(api.auditList).mockResolvedValue({ data: [] } as never);
  vi.mocked(api.cryptoPosture).mockResolvedValue({ data: null } as never);
});

describe("Today: keys and encryption strip (W41)", () => {
  it("shows the critical and high findings and the unencrypted count once an account is connected", async () => {
    vi.mocked(api.cryptoSummary).mockResolvedValue({
      data: { sources: { total: 1 }, findings: { today: 3 }, resources: { by_encryption: { none: 2 } } },
    } as never);
    renderDashboard();
    const strip = await screen.findByTestId("crypto-strip");
    expect(strip).toHaveTextContent("3 critical or high findings");
    expect(strip).toHaveTextContent("2 not encrypted");
    expect(strip).toHaveTextContent("Preview");
  });

  it("shows nothing when no account is connected, or the inventory is unavailable", async () => {
    vi.mocked(api.cryptoSummary).mockResolvedValue({ data: { sources: { total: 0 } } } as never);
    const { unmount } = renderDashboard();
    await screen.findByText("What needs a human");
    expect(screen.queryByTestId("crypto-strip")).toBeNull();
    unmount();
    vi.mocked(api.cryptoSummary).mockRejectedValue(new Error("403"));
    renderDashboard();
    await screen.findByText("What needs a human");
    expect(screen.queryByTestId("crypto-strip")).toBeNull();
  });
});

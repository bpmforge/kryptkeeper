import { render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    cryptoSummary: vi.fn(),
    cryptoAssets: vi.fn(),
    cryptoSources: vi.fn(),
    agents: vi.fn(),
  },
}));

import Bluetooth from "../pages/Bluetooth";
import { api } from "../lib/api";

const REF = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const adapter = {
  id: "ad1",
  source_id: "s1",
  kind: "radio_link",
  subtype: "bt-adapter",
  native_id: "hci0",
  name: "hci0",
  attributes: {
    sc_supported: true,
    sc_enabled: true,
    sc_only: true,
    sc_only_source: "confirmed",
    debug_keys: false,
    min_encrypt_key_size: 7,
  },
};
const bond = (id: string, attributes: Record<string, unknown>) => ({
  id,
  source_id: "s1",
  kind: "radio_link",
  subtype: "bt-bond",
  native_id: REF,
  name: REF.slice(0, 8),
  finding_count: 1,
  top_severity: "critical",
  attributes: {
    technologies: ["BR/EDR"],
    vendor_prefix: "AA:BB:CC",
    major_class: "audio",
    first_bonded_at: "2025-01-01T00:00:00Z",
    last_changed_at: "2026-01-01T00:00:00Z",
    ...attributes,
  },
});

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Bluetooth />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.cryptoSummary).mockResolvedValue({
    data: {
      bluetooth: {
        adapters: 1,
        bonds: 2,
        by_pairing_class: {
          debug: 1,
          legacy: 0,
          unauthenticated: 1,
          authenticated_p256: 0,
          authenticated_p192: 0,
          unknown: 0,
        },
      },
    },
  } as never);
  vi.mocked(api.cryptoSources).mockResolvedValue({
    data: [{ id: "s1", name: "lab-host", provider: "host" }],
  } as never);
  vi.mocked(api.cryptoAssets).mockResolvedValue({
    data: {
      assets: [
        adapter,
        bond("b1", { classic_key_type: 3 }),
        bond("b2", { classic_key_type: 4 }),
      ],
    },
  } as never);
  vi.mocked(api.agents).mockResolvedValue({
    agents: [
      {
        id: "g1",
        name: "lab-host",
        type: "linux",
        host_report: { bluetooth_status: "ok" },
      },
      {
        id: "g2",
        name: "off-host",
        type: "linux",
        host_report: { bluetooth_status: "disabled" },
      },
      { id: "g3", name: "silent-host", type: "linux" },
    ],
  } as never);
});

describe("Bluetooth page", () => {
  it("shows the Preview and Experimental badges", async () => {
    renderPage();
    expect(await screen.findByText("Preview")).toBeInTheDocument();
    expect(screen.getByText("Experimental")).toBeInTheDocument();
  });

  it("groups bonds by pairing class and lists adapter facts", async () => {
    renderPage();
    const debug = await screen.findByRole("table", { name: "Debug key bonds" });
    expect(within(debug).getByText("a1b2c3d4")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Unauthenticated (Just Works) bonds" })).toBeInTheDocument();
    const adapters = screen.getByRole("table", { name: "Bluetooth adapters" });
    expect(within(adapters).getByText("hci0")).toBeInTheDocument();
    expect(within(adapters).getByText(/confirmed/)).toBeInTheDocument();
    expect(within(adapters).getByText("7 bytes")).toBeInTheDocument();
  });

  it("never renders a full address or the whole device reference", async () => {
    const { container } = renderPage();
    await screen.findByRole("table", { name: "Debug key bonds" });
    const html = container.textContent ?? "";
    expect(html).not.toContain(REF);
    expect(html).not.toContain(REF.slice(0, 9));
    expect(html).not.toMatch(/(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}/);
  });

  it("shows the opt-in steps for hosts that are disabled or silent", async () => {
    renderPage();
    expect(
      await screen.findByText("Hosts that are not collecting Bluetooth"),
    ).toBeInTheDocument();
    expect(screen.getByText("off-host")).toBeInTheDocument();
    expect(screen.getByText("silent-host")).toBeInTheDocument();
    expect(screen.queryByText("Not opted in", { selector: "li *" })).not.toBeNull();
    expect(screen.getByText("KRYPTKEEPER_BLUETOOTH_POSTURE=true")).toBeInTheDocument();
    expect(
      screen.getByText(/kryptkeeper-agent --generate-bluetooth-sudoers/),
    ).toBeInTheDocument();
    expect(screen.getByText(/sudo visudo -cf/)).toBeInTheDocument();
  });

  it("omits the opt-in steps when every host collects", async () => {
    vi.mocked(api.agents).mockResolvedValue({
      agents: [{ id: "g1", name: "lab-host", type: "linux", host_report: { bluetooth_status: "ok" } }],
    } as never);
    renderPage();
    await screen.findByRole("table", { name: "Debug key bonds" });
    await waitFor(() =>
      expect(screen.queryByText("Hosts that are not collecting Bluetooth")).toBeNull(),
    );
  });
});

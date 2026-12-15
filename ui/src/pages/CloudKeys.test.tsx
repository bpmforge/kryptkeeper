import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    cryptoSummary: vi.fn(),
    cryptoSources: vi.fn(),
    cryptoAssets: vi.fn(),
    cryptoAsset: vi.fn(),
    sshKeyInventory: vi.fn(),
  },
}));

import CloudKeys from "./CloudKeys";
import { api } from "../lib/api";

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const keys = [
  {
    id: "k1",
    kind: "key",
    source_id: "s1",
    native_id: ARN,
    name: "payments-key",
    subtype: "aws-kms-key",
    account: "111122223333",
    region: "us-east-1",
    algorithm: "RSA_2048",
    strength_bits: 2048,
    state: "enabled",
    custody: "customer_managed",
    rotation_enabled: true,
    rotation_days: 365,
    pqc_readiness: "vulnerable",
    finding_count: 2,
    top_severity: "high",
  },
  {
    id: "k2",
    kind: "key",
    source_id: "s1",
    native_id: "alias/aws/s3",
    name: "aws/s3",
    subtype: "aws-kms-key",
    account: "111122223333",
    region: "us-east-1",
    algorithm: "SYMMETRIC_DEFAULT",
    strength_bits: 0,
    state: "not_visible",
    custody: "provider_managed",
    rotation_enabled: null,
    pqc_readiness: "unknown",
    finding_count: 0,
  },
  {
    id: "k3",
    kind: "key",
    source_id: "s1",
    native_id: "k3-native",
    name: "legacy",
    subtype: "aws-kms-key",
    algorithm: "AES_256",
    strength_bits: 256,
    state: "enabled",
    custody: "customer_managed",
    rotation_enabled: false,
    pqc_readiness: "quantum_safe",
    finding_count: 0,
  },
];

const sources = [
  {
    id: "s1",
    provider: "aws",
    name: "prod-aws",
    last_status: "ok",
    enabled: true,
  },
  {
    id: "s2",
    provider: "azure",
    name: "prod-azure",
    last_status: "partial",
    last_error_class: "access_denied",
    enabled: true,
  },
];

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/inventory/keys"]}>
        <Routes>
          <Route path="/inventory/keys" element={<CloudKeys />} />
          <Route path="/crypto-sources" element={<p>Sources page</p>} />
          <Route path="/inventory/keys/:id" element={<p>Key page</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.cryptoSummary).mockResolvedValue({
    data: {
      keys: { total: 3, by_custody: { customer_managed: 2 } },
      findings: { by_severity: { high: 2, critical: 1, low: 4 } },
      sources: { total: 2, failed: 0 },
    },
  } as never);
  vi.mocked(api.cryptoSources).mockResolvedValue({ data: sources } as never);
  vi.mocked(api.sshKeyInventory).mockResolvedValue({
    data: {
      keys: [
        {
          provider: "ssh-host",
          location: "web-1:22",
          key_id: "web-1:22/ssh-ed25519",
          algorithm: "ssh-ed25519",
          state: "active",
          rotation_enabled: false,
          pqc_readiness: "vulnerable",
        },
      ],
      next_cursor: "",
    },
  } as never);
  vi.mocked(api.cryptoAssets).mockResolvedValue({
    data: { assets: keys },
  } as never);
});

describe("CloudKeys", () => {
  it("renders stored keys with custody, strength, rotation and findings", async () => {
    renderPage();
    await screen.findByRole("link", { name: "payments-key" });
    const table = screen.getByRole("table", { name: "Stored cloud keys" });
    expect(
      within(table).getByRole("link", { name: "payments-key" }),
    ).toHaveAttribute("href", "/inventory/keys/k1");
    expect(within(table).getAllByText("Customer managed")).toHaveLength(2);
    expect(within(table).getByText("2048 bits")).toBeInTheDocument();
    expect(within(table).getByText("unknown")).toBeInTheDocument();
    expect(
      within(table).getByText("Enabled every 365 days"),
    ).toBeInTheDocument();
    expect(within(table).getByText("Off")).toBeInTheDocument();
    expect(within(table).getByText("Not applicable")).toBeInTheDocument();
    expect(
      within(table).getByText("Not visible to this account"),
    ).toBeInTheDocument();
    expect(within(table).getByText("Vulnerable")).toBeInTheDocument();
    expect(within(table).getByText("High")).toBeInTheDocument();
    expect(screen.getByTitle(ARN).textContent).toContain("…");
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(document.title).toBe("Cloud Keys · Kryptkeeper");
    // MetricCards come from the summary: high + critical = 3.
    expect(
      screen.getByRole("button", { name: /Open high or critical findings: 3/ }),
    ).toBeInTheDocument();
  });

  it("sends filters to the API", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("link", { name: "payments-key" });
    await user.selectOptions(
      screen.getByLabelText("Custody"),
      "customer_managed",
    );
    await user.selectOptions(screen.getByLabelText("Has findings"), "critical");
    await user.selectOptions(screen.getByLabelText("State"), "all");
    await user.type(screen.getByLabelText("Search keys"), "pay");
    await waitFor(() =>
      expect(api.cryptoAssets).toHaveBeenLastCalledWith(
        expect.objectContaining({
          kind: "key",
          custody: "customer_managed",
          finding: "any",
          severity: "critical",
          state: "all",
          q: "pay",
        }),
      ),
    );
  });

  it("shows relations and findings for a key on demand", async () => {
    vi.mocked(api.cryptoAsset).mockResolvedValue({
      data: {
        asset: keys[0],
        relations: [
          {
            direction: "out",
            relation: "protects",
            id: "b1",
            name: "payments-bucket",
            kind: "protected_resource",
          },
        ],
        findings: [
          { code: "no_rotation", severity: "high", message: "Rotation is off" },
          { code: "x", severity: "low", message: "hidden", suppressed: true },
        ],
      },
    } as never);
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("link", { name: "payments-key" });
    expect(api.cryptoAsset).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", {
        name: "Show relations and findings for payments-key",
      }),
    );
    expect(await screen.findByText("payments-bucket")).toBeInTheDocument();
    expect(screen.getByText("Protects")).toBeInTheDocument();
    expect(screen.getByText("Rotation is off")).toBeInTheDocument();
    expect(screen.queryByText("hidden")).not.toBeInTheDocument();
    expect(api.cryptoAsset).toHaveBeenCalledWith("k1");
  });

  it("renders a 5,000-key inventory one page at a time", async () => {
    const big = Array.from({ length: 5000 }, (_, i) => ({
      ...keys[0],
      id: `bulk-${i}`,
      name: `bulk-key-${i}`,
      native_id: `bulk-native-${i}`,
    }));
    vi.mocked(api.cryptoAssets).mockImplementation((async (p: {
      cursor?: string;
      limit?: number;
    }) => {
      const start = p.cursor ? Number(p.cursor) : 0;
      const end = start + (p.limit ?? 100);
      return {
        data: {
          assets: big.slice(start, end),
          next_cursor: end < big.length ? String(end) : "",
        },
      };
    }) as never);
    const t0 = performance.now();
    renderPage();
    await screen.findByRole("link", { name: "bulk-key-0" });
    const elapsed = performance.now() - t0;
    // Only the first page is requested and rendered; the rest waits for
    // "Load more", so the page cost does not grow with the inventory.
    expect(api.cryptoAssets).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Showing 100 keys")).toBeInTheDocument();
    expect(elapsed).toBeLessThan(3000);
  });

  it("shows SSH keys from the SSH keys route, paged", async () => {
    vi.mocked(api.sshKeyInventory)
      .mockResolvedValueOnce({
        data: {
          keys: [
            {
              provider: "ssh-host",
              location: "web-1:22",
              key_id: "web-1:22/ssh-ed25519",
              algorithm: "ssh-ed25519",
              state: "active",
              pqc_readiness: "vulnerable",
            },
          ],
          next_cursor: "1",
        },
      } as never)
      .mockResolvedValueOnce({
        data: {
          keys: [
            {
              provider: "ssh-user",
              location: "bastion",
              key_id: "SHA256:u1",
              algorithm: "RSA_2048",
              state: "authorized",
              pqc_readiness: "vulnerable",
            },
          ],
          next_cursor: "",
        },
      } as never);
    const user = userEvent.setup();
    renderPage();
    const ssh = await screen.findByRole("table", { name: "SSH keys" });
    expect(within(ssh).getByText("web-1:22")).toBeInTheDocument();
    expect(within(ssh).getByText("PQC readiness")).toBeInTheDocument();
    expect(api.sshKeyInventory).toHaveBeenCalledWith({
      cursor: undefined,
      limit: 100,
    });
    const panel = ssh.closest("section, div") as HTMLElement;
    await user.click(
      within(panel.parentElement as HTMLElement).getByRole("button", {
        name: "Load more",
      }),
    );
    expect(await screen.findByText("bastion")).toBeInTheDocument();
    expect(api.sshKeyInventory).toHaveBeenLastCalledWith({
      cursor: "1",
      limit: 100,
    });
  });

  it("says so when no SSH keys were found", async () => {
    vi.mocked(api.sshKeyInventory).mockResolvedValue({
      data: { keys: [], next_cursor: "" },
    } as never);
    renderPage();
    expect(
      await screen.findByText("No SSH keys have been discovered."),
    ).toBeInTheDocument();
  });

  it("shows per-source status and a partial failure in plain words", async () => {
    renderPage();
    expect(
      await screen.findByText(
        /Partial result: some cloud sources had problems/,
      ),
    ).toBeInTheDocument();
    const strip = screen.getByRole("list", { name: "Per-source status" });
    expect(within(strip).getByText(/prod-aws \(AWS\): OK/)).toBeInTheDocument();
    expect(
      within(strip).getByText(
        /prod-azure \(Azure\): Partial — The credentials were refused for part of the account/,
      ),
    ).toBeInTheDocument();
  });

  it("points an empty inventory at Sources", async () => {
    vi.mocked(api.cryptoAssets).mockResolvedValue({
      data: { assets: [] },
    } as never);
    vi.mocked(api.cryptoSources).mockResolvedValue({ data: [] } as never);
    const user = userEvent.setup();
    renderPage();
    await user.click(
      await screen.findByRole("button", { name: "Connect a cloud account" }),
    );
    expect(await screen.findByText("Sources page")).toBeInTheDocument();
  });

  it("shows access denied on a 403 and the hub message on a 503", async () => {
    vi.mocked(api.cryptoAssets).mockRejectedValue(
      Object.assign(new Error("nope"), { status: 403 }),
    );
    const first = renderPage();
    expect(await screen.findByText("Access denied")).toBeInTheDocument();
    first.unmount();
    vi.mocked(api.cryptoAssets).mockRejectedValue(
      Object.assign(new Error("x"), { status: 503 }),
    );
    renderPage();
    expect(
      await screen.findByText(
        "The crypto inventory is not available on this hub.",
      ),
    ).toBeInTheDocument();
  });
});

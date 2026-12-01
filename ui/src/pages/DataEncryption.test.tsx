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
  },
}));

import DataEncryption from "./DataEncryption";
import { api } from "../lib/api";

const res = (id: string, over: Record<string, unknown> = {}) => ({
  id,
  kind: "protected_resource",
  source_id: "s1",
  name: `bucket-${id}`,
  subtype: "s3-bucket",
  region: "us-east-1",
  encryption: "kms",
  custody: "customer_managed",
  finding_count: 0,
  ...over,
});

function renderPage(path = "/data-encryption") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/data-encryption" element={<DataEncryption />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.cryptoSummary).mockResolvedValue({
    data: {
      resources: {
        total: 40,
        by_encryption: { none: 3, kms: 30 },
        by_custody: { provider_owned: 4, provider_managed: 6, customer_managed: 30 },
        by_subtype: { "s3-bucket": 20, "ebs-volume": 20 },
      },
    },
  } as never);
  vi.mocked(api.cryptoSources).mockResolvedValue({
    data: [{ id: "s1", provider: "aws", name: "prod-aws" }],
  } as never);
  vi.mocked(api.cryptoAssets).mockResolvedValue({
    data: {
      assets: [
        res("a"),
        res("b", { encryption: "none", custody: "", finding_count: 1, top_severity: "critical" }),
        res("c", { encryption: "dsse" }),
        res("d", { encryption: "provider_default", custody: "provider_owned" }),
      ],
    },
  } as never);
});

describe("DataEncryption", () => {
  it("shows encryption states, metrics and the Preview badge", async () => {
    renderPage();
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Not encrypted")).toBeInTheDocument();
    expect(within(table).getByText("Double encrypted")).toBeInTheDocument();
    expect(within(table).getByText("Provider default")).toBeInTheDocument();
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /On provider-owned or managed keys: 10/ }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Customer-managed: 30/ })).toBeInTheDocument();
    expect(document.title).toBe("Data Encryption · Kryptkeeper");
  });

  it("passes the filters to the API and honours ?q=", async () => {
    const user = userEvent.setup();
    renderPage("/data-encryption?q=orders");
    await screen.findByRole("table");
    expect(api.cryptoAssets).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "protected_resource", q: "orders" }),
    );
    await user.selectOptions(screen.getByLabelText("Encryption"), "none");
    await user.selectOptions(screen.getByLabelText("Type"), "s3-bucket");
    await waitFor(() =>
      expect(api.cryptoAssets).toHaveBeenLastCalledWith(
        expect.objectContaining({ encryption: "none", subtype: "s3-bucket" }),
      ),
    );
  });

  it("loads more with the cursor", async () => {
    vi.mocked(api.cryptoAssets).mockImplementation(((p: { cursor?: string }) =>
      Promise.resolve(
        p.cursor
          ? { data: { assets: [res("z")] } }
          : { data: { assets: [res("a")], next_cursor: "c1" } },
      )) as never);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("bucket-a");
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("bucket-z")).toBeInTheDocument();
    expect(screen.getByText("bucket-a")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
  });

  it("looks up the protecting key lazily and links to it", async () => {
    vi.mocked(api.cryptoAsset).mockResolvedValue({
      data: {
        asset: res("a"),
        relations: [
          { direction: "in", relation: "protects", type: "crypto_asset", id: "k1", name: "payments-key" },
        ],
      },
    } as never);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("bucket-a");
    expect(api.cryptoAsset).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /Show protecting key for bucket-a/ }));
    const link = await screen.findByRole("link", { name: "payments-key" });
    expect(link).toHaveAttribute("href", "/inventory/keys/k1");
    expect(api.cryptoAsset).toHaveBeenCalledTimes(1);
  });

  it("points an empty inventory at Sources", async () => {
    vi.mocked(api.cryptoAssets).mockResolvedValue({ data: { assets: [] } } as never);
    renderPage();
    expect(
      await screen.findByRole("button", { name: "Connect a cloud account" }),
    ).toBeInTheDocument();
  });

  it("shows access denied on a 403", async () => {
    vi.mocked(api.cryptoAssets).mockRejectedValue(
      Object.assign(new Error("no"), { status: 403 }),
    );
    renderPage();
    expect(await screen.findByText("Access denied")).toBeInTheDocument();
  });
});

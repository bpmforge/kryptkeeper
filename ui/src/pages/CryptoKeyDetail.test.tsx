import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: { cryptoAsset: vi.fn(), cryptoKeyBlastRadius: vi.fn() },
}));

import CryptoKeyDetail from "./CryptoKeyDetail";
import { api } from "../lib/api";

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/inventory/keys/k1"]}>
        <Routes>
          <Route path="/inventory/keys/:id" element={<CryptoKeyDetail />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const asset = {
  id: "k1",
  kind: "key",
  name: "payments-key",
  native_id: "arn:aws:kms:eu-west-1:1:key/abc",
  account: "111122223333",
  region: "eu-west-1",
  algorithm: "RSA_2048",
  strength_bits: 2048,
  state: "enabled",
  custody: "customer_managed",
  rotation_enabled: false,
  pqc_readiness: "vulnerable",
  first_seen_at: "2026-10-01T00:00:00Z",
  last_seen_at: "2026-11-30T00:00:00Z",
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.cryptoKeyBlastRadius).mockResolvedValue({
    data: {
      total_affected: 2,
      severity: "high",
      affected_assets: {
        protected_resource: [
          { id: "r1", name: "orders-bucket", kind: "protected_resource", subtype: "s3-bucket", encryption: "kms" },
          { id: "r2", name: "orders-db", kind: "protected_resource", subtype: "rds-instance", encryption: "kms" },
        ],
      },
    },
  } as never);
});

describe("CryptoKeyDetail", () => {
  it("lists what the key protects, its findings and the blast radius", async () => {
    vi.mocked(api.cryptoAsset).mockResolvedValue({
      data: {
        asset,
        source: { id: "s1", name: "prod-aws", provider: "aws" },
        findings: [
          {
            code: "key.rotation_off",
            severity: "medium",
            asset_id: "k1",
            message: "Automatic rotation is turned off for this key.",
          },
        ],
        relations: [
          { direction: "out", relation: "protects", type: "crypto_asset", id: "r1", name: "orders-bucket", subtype: "s3-bucket", encryption: "kms" },
          { direction: "out", relation: "wraps", type: "crypto_asset", id: "k9", kind: "key", name: "child-key" },
          { direction: "in", relation: "wraps", type: "crypto_asset", id: "k0", kind: "key", name: "root-key" },
        ],
      },
    } as never);
    renderPage();
    expect(
      await screen.findByText("What this key protects (1)"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "orders-bucket" })).toHaveAttribute(
      "href",
      "/data-encryption?q=orders-bucket",
    );
    expect(screen.getByText("Customer key (KMS)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "child-key" })).toHaveAttribute(
      "href",
      "/inventory/keys/k9",
    );
    expect(screen.getByRole("link", { name: "root-key" })).toBeInTheDocument();
    expect(
      screen.getByText("Automatic rotation is turned off for this key."),
    ).toBeInTheDocument();
    expect(screen.getByText(/What stops working/)).toBeInTheDocument();
    expect(await screen.findByText(/orders-db/)).toBeInTheDocument();
    expect(screen.getByText("Severity: high")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(api.cryptoKeyBlastRadius).toHaveBeenCalledWith("k1");
    expect(document.title).toBe("payments-key · Kryptkeeper");
  });

  it("says so when a key protects nothing", async () => {
    vi.mocked(api.cryptoAsset).mockResolvedValue({
      data: { asset, relations: [], findings: [] },
    } as never);
    vi.mocked(api.cryptoKeyBlastRadius).mockResolvedValue({
      data: { total_affected: 0, severity: "none" },
    } as never);
    renderPage();
    expect(
      await screen.findByText(/protects nothing the inventory knows about/),
    ).toBeInTheDocument();
    expect(await screen.findByText(/Nothing in the inventory depends/)).toBeInTheDocument();
  });

  it("explains a not_visible key and links to Sources", async () => {
    vi.mocked(api.cryptoAsset).mockResolvedValue({
      data: { asset: { ...asset, state: "not_visible" }, relations: [], findings: [] },
    } as never);
    renderPage();
    expect(
      (await screen.findAllByText("Not visible to this account")).length,
    ).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Go to Sources" })).toHaveAttribute(
      "href",
      "/crypto-sources",
    );
  });
});

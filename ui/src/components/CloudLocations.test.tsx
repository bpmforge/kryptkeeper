import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({ api: { certificateCloudLocations: vi.fn() } }));

import { CloudLocations } from "./CloudLocations";
import { api } from "../lib/api";

function wrap() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <CloudLocations fingerprint="ab12" />
    </QueryClientProvider>,
  );
}

const live = {
  provider: "aws-acm",
  account: "111122223333",
  region: "us-east-1",
  resource_id: "arn:aws:acm:us-east-1:111122223333:certificate/live",
  status: "ISSUED",
  in_use: true,
  first_seen_at: "2026-12-01T00:00:00Z",
  last_seen_at: "2026-12-28T00:00:00Z",
  currently_active: true,
};

beforeEach(() => vi.clearAllMocks());

describe("CloudLocations (W38-05)", () => {
  it("shows the provider, account, region and resource of each cloud entry", async () => {
    vi.mocked(api.certificateCloudLocations).mockResolvedValue({
      data: { fingerprint_sha256: "ab12", locations: [live] },
    });
    wrap();
    expect(await screen.findByText("AWS Certificate Manager")).toBeInTheDocument();
    expect(screen.getByText("111122223333")).toBeInTheDocument();
    expect(screen.getByText("us-east-1")).toBeInTheDocument();
    expect(screen.getByText(live.resource_id)).toBeInTheDocument();
    expect(screen.getByText("ISSUED, attached to a resource")).toBeInTheDocument();
    expect(screen.queryByText(/no longer counted as active/)).not.toBeInTheDocument();
  });

  it("says when every entry was deleted at the source", async () => {
    vi.mocked(api.certificateCloudLocations).mockResolvedValue({
      data: {
        fingerprint_sha256: "ab12",
        removed_at_source: "2026-12-28T10:00:00Z",
        locations: [{ ...live, provider: "azure-keyvault", account: "kv-prod", currently_active: false, removed_at: "2026-12-28T10:00:00Z" }],
      },
    });
    wrap();
    expect(await screen.findByText(/no longer counted as active/)).toBeInTheDocument();
    expect(screen.getByText("Vault")).toBeInTheDocument();
    expect(screen.getByText(/^Deleted at the source/)).toBeInTheDocument();
  });

  it("renders nothing for a certificate no cloud scan found", async () => {
    vi.mocked(api.certificateCloudLocations).mockResolvedValue({ data: { fingerprint_sha256: "ab12", locations: [] } });
    const { container } = wrap();
    await vi.waitFor(() => expect(api.certificateCloudLocations).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

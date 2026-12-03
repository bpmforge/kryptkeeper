import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    cryptoSources: vi.fn(),
    createCryptoSource: vi.fn(),
    updateCryptoSource: vi.fn(),
    deleteCryptoSource: vi.fn(),
    refreshCryptoSource: vi.fn(),
    credentials: vi.fn(),
    authzCheck: vi.fn(),
  },
}));

import CryptoSources from "./CryptoSources";
import { api } from "../lib/api";
import { toast } from "sonner";

const src = (over: Record<string, unknown> = {}) => ({
  id: "s1",
  provider: "aws",
  name: "prod-aws",
  scope: { regions: ["us-east-1"], services: ["kms", "s3"] },
  cloud_identity: "111122223333",
  schedule_minutes: 360,
  enabled: true,
  last_status: "ok",
  last_run_at: "2026-11-30T10:00:00Z",
  next_run_at: "2099-01-01T00:00:00Z",
  asset_count: 12,
  ...over,
});

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CryptoSources />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function role(r: string) {
  vi.mocked(api.authzCheck).mockResolvedValue({ role: r, scopes: [] } as never);
}

beforeEach(() => {
  vi.clearAllMocks();
  role("pki-admin");
  vi.mocked(api.credentials).mockResolvedValue({
    data: { items: [{ id: "c1", name: "azure-reader" }] },
  } as never);
  vi.mocked(api.cryptoSources).mockResolvedValue({ data: [src()] } as never);
});
afterEach(() => vi.useRealTimers());

describe("CryptoSources", () => {
  it("maps status and error class to plain words", async () => {
    vi.mocked(api.cryptoSources).mockResolvedValue({
      data: [
        src(),
        src({ id: "s2", name: "azure-one", provider: "azure", scope: { subscription_id: "sub-1" }, last_status: "partial", last_error_class: "access_denied" }),
        src({ id: "s3", name: "gcp-one", provider: "gcp", last_status: "failed", last_error_class: "identity_mismatch" }),
        src({ id: "s4", name: "fresh", last_status: "", last_run_at: undefined }),
        src({ id: "s5", name: "busy", running: true }),
        src({ id: "s6", name: "odd", last_status: "failed", last_error_class: "weird_word" }),
      ],
    } as never);
    renderPage();
    const table = await screen.findByRole("table");
    expect(within(table).getByText("OK")).toBeInTheDocument();
    expect(within(table).getByText("Partial")).toBeInTheDocument();
    expect(
      within(table).getByText("The credentials were refused for part of the account"),
    ).toBeInTheDocument();
    expect(
      within(table).getByText(
        "The credentials belong to a different account than the source is pinned to",
      ),
    ).toBeInTheDocument();
    expect(within(table).getByText("Waiting for first refresh")).toBeInTheDocument();
    expect(within(table).getByText("Running")).toBeInTheDocument();
    expect(within(table).getByText("weird_word")).toBeInTheDocument();
    expect(screen.getByText("Preview")).toBeInTheDocument();
    expect(document.title).toBe("Sources · Kryptkeeper");
  });

  it("creates an AWS source on the hub identity with the account id", async () => {
    vi.mocked(api.createCryptoSource).mockResolvedValue({ data: src() } as never);
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Add source/ }));
    await user.type(screen.getByLabelText("Name"), "new-aws");
    await user.type(screen.getByLabelText("Regions"), "us-east-1, eu-west-1");
    const submit = within(screen.getByRole("dialog")).getByRole("button", { name: "Add source" });
    expect(submit).toBeDisabled(); // ambient identity without an account id
    await user.type(screen.getByLabelText("AWS account id"), "123456789012");
    await user.click(screen.getByLabelText("kms"));
    await user.click(submit);
    await waitFor(() =>
      expect(api.createCryptoSource).toHaveBeenCalledWith({
        provider: "aws",
        name: "new-aws",
        scope: { services: ["kms"], regions: ["us-east-1", "eu-west-1"] },
        cloud_identity: "123456789012",
        schedule_minutes: 360,
        enabled: true,
      }),
    );
  });

  it("creates an Azure source with a credential and shows a 400 message", async () => {
    vi.mocked(api.createCryptoSource).mockRejectedValue(
      Object.assign(new Error("scope.subscription_id is not a valid GUID"), { status: 400 }),
    );
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Add source/ }));
    await user.selectOptions(screen.getByLabelText("Provider"), "azure");
    await user.type(screen.getByLabelText("Name"), "az");
    await user.type(screen.getByLabelText("Subscription id"), "bad");
    await user.selectOptions(await screen.findByRole("option", { name: "azure-reader" }).then((o) => o.closest("select")!), "c1");
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Add source" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "scope.subscription_id is not a valid GUID",
    );
    expect(api.createCryptoSource).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: "azure",
        credential_ref: "c1",
        scope: expect.objectContaining({ subscription_id: "bad" }),
      }),
    );
  });

  it("creates a Vault or OpenBao source with its scope and a credential", async () => {
    vi.mocked(api.createCryptoSource).mockResolvedValue({ data: src() } as never);
    vi.mocked(api.credentials).mockResolvedValue({
      data: { items: [{ id: "c9", name: "vault-reader" }] },
    } as never);
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Add source/ }));
    // The provider change resets the form, so it comes first.
    await user.selectOptions(screen.getByLabelText("Provider"), "vault");
    await user.type(screen.getByLabelText("Name"), "prod-bao");
    expect(screen.getByLabelText("Server address")).toBeInTheDocument();
    expect(screen.getByLabelText("KV mounts")).toBeInTheDocument();
    expect(screen.getByLabelText("Transit mounts")).toBeInTheDocument();
    expect(screen.getByLabelText("Path prefixes")).toBeInTheDocument();
    expect(screen.getByLabelText("Most secrets")).toBeInTheDocument();
    expect(screen.queryByLabelText("Regions")).not.toBeInTheDocument();
    const submit = within(screen.getByRole("dialog")).getByRole("button", { name: "Add source" });
    expect(submit).toBeDisabled(); // no server address or credential yet
    await user.type(screen.getByLabelText("Server address"), "https://bao.example.com:8200");
    expect(submit).toBeDisabled(); // still no credential
    await user.type(screen.getByLabelText("KV mounts"), "secret, apps");
    await user.type(screen.getByLabelText("Transit mounts"), "transit");
    await user.type(screen.getByLabelText("Path prefixes"), "prod/");
    await user.type(screen.getByLabelText("Most secrets"), "500");
    await user.selectOptions(
      await screen.findByRole("option", { name: "vault-reader" }).then((o) => o.closest("select")!),
      "c9",
    );
    await user.click(submit);
    await waitFor(() =>
      expect(api.createCryptoSource).toHaveBeenCalledWith({
        provider: "vault",
        name: "prod-bao",
        scope: {
          services: [],
          kv_mounts: ["secret", "apps"],
          transit_mounts: ["transit"],
          path_prefixes: ["prod/"],
          max_secrets: 500,
        },
        credential_ref: "c9",
        endpoint_url: "https://bao.example.com:8200",
        schedule_minutes: 360,
        enabled: true,
      }),
    );
  });

  it("gives read-only sources no edit or delete", async () => {
    vi.mocked(api.cryptoSources).mockResolvedValue({
      data: [src({ read_only: true })],
    } as never);
    renderPage();
    await screen.findByText("From the hub environment");
    expect(screen.queryByRole("button", { name: /Edit prod-aws/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete prod-aws/ })).not.toBeInTheDocument();
  });

  it("hides every write control from a viewer", async () => {
    role("pki-viewer");
    renderPage();
    await screen.findByText("prod-aws");
    expect(screen.queryByRole("button", { name: /Add source/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Refresh prod-aws now/ })).not.toBeInTheDocument();
  });

  it("confirms a delete and warns the inventory is removed", async () => {
    vi.mocked(api.deleteCryptoSource).mockResolvedValue(undefined as never);
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Delete prod-aws" }));
    expect(screen.getByText(/inventory collected from this source/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete source" }));
    await waitFor(() => expect(api.deleteCryptoSource).toHaveBeenCalledWith("s1"));
  });

  it("refreshes and polls every 3 seconds until the run is done", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    vi.mocked(api.refreshCryptoSource).mockResolvedValue(undefined as never);
    vi.mocked(api.cryptoSources)
      .mockResolvedValueOnce({ data: [src()] } as never) // initial
      .mockResolvedValueOnce({ data: [src({ running: true })] } as never) // after POST
      .mockResolvedValueOnce({ data: [src({ running: true })] } as never) // poll 1
      .mockResolvedValue({
        data: [src({ running: false, last_run_at: "2026-12-01T10:00:00Z" })],
      } as never);
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Refresh prod-aws now" }));
    await waitFor(() => expect(api.refreshCryptoSource).toHaveBeenCalledWith("s1"));
    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(toast.success).not.toHaveBeenCalled();
    await act(() => vi.advanceTimersByTimeAsync(3100));
    expect(toast.success).not.toHaveBeenCalled();
    await act(() => vi.advanceTimersByTimeAsync(3100));
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        expect.stringContaining("prod-aws: refresh finished"),
      ),
    );
  });

  it("explains what a source is when there are none", async () => {
    vi.mocked(api.cryptoSources).mockResolvedValue({ data: [] } as never);
    renderPage();
    expect(await screen.findByText("Connect a cloud account")).toBeInTheDocument();
    expect(screen.getByText(/list, describe and get-configuration calls only/)).toBeInTheDocument();
  });
});

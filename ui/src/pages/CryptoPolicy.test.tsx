import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("../lib/api", () => ({
  api: {
    cryptoPolicy: vi.fn(),
    updateCryptoPolicy: vi.fn(),
    authzCheck: vi.fn(),
  },
}));

import CryptoPolicyPage from "./CryptoPolicy";
import { POLICY_GROUPS, rangeError } from "../lib/cryptoPolicy";
import { api } from "../lib/api";

const policy = {
  profile: "nist-2030",
  require_customer_managed_keys: false,
  max_rotation_days: 365,
  secret_max_age_days: 365,
  import_expiry_window_days: 30,
  bt_min_le_key_bytes: 16,
  bt_require_sc_only: false,
  bt_stale_bond_days: 365,
  account_secret_max_age_days: 365,
  account_unused_days: 90,
  disk_min_argon2_mib: 64,
  keystore_min_mac_iterations: 2048,
  vault_keyring_max_age_days: 365,
  secret_require_expiry: false,
  profiles: ["nist-2030", "cnsa-2.0"],
};

function renderPage(role = "pki-admin") {
  vi.mocked(api.authzCheck).mockResolvedValue({ service: "", authenticated: true, principal: "p", role } as never);
  vi.mocked(api.cryptoPolicy).mockResolvedValue({ data: policy } as never);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CryptoPolicyPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

describe("Crypto policy page (W41-08)", () => {
  it("shows the stored policy and saves every field the API takes", async () => {
    const user = userEvent.setup();
    vi.mocked(api.updateCryptoPolicy).mockResolvedValue({ data: policy } as never);
    renderPage();
    const rotation = await screen.findByLabelText("Rotate keys at least every (days)");
    expect(rotation).toHaveValue("365");
    await user.clear(rotation);
    await user.type(rotation, "180");
    await user.selectOptions(screen.getByLabelText("Profile"), "cnsa-2.0");
    await user.click(screen.getByLabelText(/^Require customer-managed keys/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save policy" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(api.updateCryptoPolicy).toHaveBeenCalledTimes(1));
    const body = vi.mocked(api.updateCryptoPolicy).mock.calls[0][0] as Record<string, unknown>;
    expect(body.profile).toBe("cnsa-2.0");
    expect(body.max_rotation_days).toBe(180);
    expect(body.require_customer_managed_keys).toBe(true);
    // The hub's decoder refuses unknown fields, and "profiles" is read-only.
    const { profiles: _ignored, ...writable } = policy;
    void _ignored;
    expect(Object.keys(body).sort()).toEqual(Object.keys(writable).sort());
  });

  it("blocks a value outside the hub's range and says why", async () => {
    const user = userEvent.setup();
    renderPage();
    const field = await screen.findByLabelText("Shortest LE encryption key (bytes)");
    await user.clear(field);
    await user.type(field, "4");
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText("Between 7 and 16.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save policy" })).toBeDisabled();
  });

  it("is read-only for anyone but an administrator", async () => {
    renderPage("pki-viewer");
    expect(await screen.findByLabelText("Rotate keys at least every (days)")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save policy" })).not.toBeInTheDocument();
    expect(screen.getByText("Only an administrator can change the policy.")).toBeInTheDocument();
  });

  it("covers each numeric field of the policy once", () => {
    const keys = POLICY_GROUPS.flatMap((g) => g.numbers.map((f) => f.key));
    expect(new Set(keys).size).toBe(keys.length);
    expect(rangeError(POLICY_GROUPS[0].numbers[0], "1.5")).toBe("Enter a whole number.");
  });
});

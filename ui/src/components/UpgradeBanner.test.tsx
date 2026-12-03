import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../lib/api")>();
  return { ...orig, fetchJSON: vi.fn(), api: { authzCheck: vi.fn() } };
});

import { UpgradeBanner } from "./UpgradeBanner";
import { api, fetchJSON } from "../lib/api";

const fetchMock = vi.mocked(fetchJSON);
const authzMock = vi.mocked(api.authzCheck);

const finding = {
  id: "opsgenie_channels",
  title: "Notification rules that deliver through Opsgenie",
  count: 3,
  names: ["acme-oncall", "ops-pager"],
  action: "Move each rule to PagerDuty.",
};

function hub(findings: (typeof finding)[]) {
  fetchMock.mockImplementation(async (path: string) => {
    if (path === "/system/upgrade-readiness")
      return { data: { findings, unchecked: [] } };
    return undefined;
  });
}

function role(r: string, principal = "alice") {
  authzMock.mockResolvedValue({
    service: "kryptkeeper",
    authenticated: true,
    principal,
    role: r,
    scopes: [],
  });
}

function renderBanner() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <UpgradeBanner />
    </QueryClientProvider>,
  );
}

describe("UpgradeBanner", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    authzMock.mockReset();
    window.localStorage.clear();
  });

  it("lists findings with names and the action for an admin", async () => {
    hub([finding]);
    role("pki-admin");
    renderBanner();
    const banner = await screen.findByTestId("upgrade-banner");
    expect(banner).toHaveTextContent("acme-oncall, ops-pager, and 1 more");
    expect(banner).toHaveTextContent("Move each rule to PagerDuty.");
  });

  it("is hidden when the list is empty", async () => {
    hub([]);
    role("pki-admin");
    renderBanner();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith("/system/upgrade-readiness"),
    );
    expect(screen.queryByTestId("upgrade-banner")).not.toBeInTheDocument();
  });

  it("never asks a non-admin for the report and shows nothing", async () => {
    hub([finding]);
    role("viewer");
    renderBanner();
    await waitFor(() => expect(authzMock).toHaveBeenCalled());
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.queryByTestId("upgrade-banner")).not.toBeInTheDocument();
  });

  it("stays dismissed per user, and returns when a finding grows", async () => {
    hub([finding]);
    role("pki-admin", "alice");
    const user = userEvent.setup();
    const first = renderBanner();
    await user.click(await screen.findByRole("button", { name: "Dismiss" }));
    expect(screen.queryByTestId("upgrade-banner")).not.toBeInTheDocument();
    first.unmount();

    renderBanner();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(screen.queryByTestId("upgrade-banner")).not.toBeInTheDocument();

    // Another user on the same browser still sees it.
    role("pki-admin", "bob");
    const other = renderBanner();
    expect(await screen.findAllByTestId("upgrade-banner")).not.toHaveLength(0);
    other.unmount();

    // A changed list is new information.
    hub([{ ...finding, count: 4 }]);
    role("pki-admin", "alice");
    renderBanner();
    expect(await screen.findAllByTestId("upgrade-banner")).not.toHaveLength(0);
  });

  it("survives blocked storage", async () => {
    hub([finding]);
    role("pki-admin");
    const spy = vi
      .spyOn(Storage.prototype, "getItem")
      .mockImplementation(() => {
        throw new Error("blocked");
      });
    renderBanner();
    expect(await screen.findByTestId("upgrade-banner")).toBeInTheDocument();
    spy.mockRestore();
  });
});

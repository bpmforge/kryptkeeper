import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const authz = { role: "pki-admin", principal: "alice" };
vi.mock("../lib/auth", async (orig) => ({
  ...(await orig<typeof import("../lib/auth")>()),
  useAuthz: () => ({ data: authz }),
}));
vi.mock("../lib/api", async (orig) => ({
  ...(await orig<typeof import("../lib/api")>()),
  api: { pendingActions: vi.fn() },
}));
vi.mock("../lib/actionsApi", async (orig) => ({
  ...(await orig<typeof import("../lib/actionsApi")>()),
  actionsApi: {
    suggestions: vi.fn(),
    dryRun: vi.fn(),
    propose: vi.fn(),
    testWriteAccess: vi.fn(),
    approve: vi.fn(),
    runs: vi.fn(),
    run: vi.fn(),
    undo: vi.fn(),
    settings: vi.fn(),
    updateSettings: vi.fn(),
  },
}));

import Actions from "./Actions";
import { api } from "../lib/api";
import { actionsApi } from "../lib/actionsApi";

const HASH = "a".repeat(64);

const plan = (over: Record<string, unknown> = {}) => ({
  action_type: "crypto.key.enable_rotation",
  class: "A" as const,
  resource: { source_id: "s1", kind: "kms_key", id: "arn:aws:kms:key/1" },
  before: { rotation: "disabled" },
  after: { rotation: "enabled" },
  steps: [
    {
      n: 1,
      call: "EnableKeyRotation",
      target: "arn:aws:kms:key/1",
      params: { period_days: "365" },
      precondition: { rotation: "disabled" },
      expect: { rotation: "enabled" },
    },
  ],
  undo: [{ n: 1, call: "DisableKeyRotation", target: "arn:aws:kms:key/1" }],
  planned_at: "2026-12-03T10:00:00Z",
  ...over,
});

const settings = (over: Record<string, unknown> = {}) => ({
  tenant_enabled: false,
  kill_switch: false,
  sources: [
    { source_id: "s1", name: "prod-aws", provider: "aws", enabled: true, write_credential_ref: "kv/aws-write" },
    { source_id: "s2", name: "prod-azure", provider: "azure", enabled: false },
  ],
  limits: {
    max_open_per_source: 5,
    max_runs_per_day_per_source: 3,
    observation_window_days: 7,
    rollback_grace_hours: 24,
  },
  ...over,
});

const pendingRow = (over: Record<string, unknown> = {}) => ({
  id: "p1",
  action_type: "crypto.key.enable_rotation",
  params: { plan: plan(), plan_hash: HASH },
  proposed_by: "bob",
  rationale: "Rotation is disabled",
  status: "pending",
  created_at: "2026-12-03T10:00:00Z",
  ...over,
});

const run = (over: Record<string, unknown> = {}) => ({
  id: "r1",
  state: "done",
  action_type: "crypto.key.enable_rotation",
  class: "A",
  resource: { source_id: "s1", kind: "kms_key", id: "arn:aws:kms:key/1" },
  plan_hash: HASH,
  plan: plan(),
  steps: [{ phase: "execute", n: 1, state: "ok", at: "2026-12-03T10:01:00Z" }],
  verify: { ok: true },
  created_at: "2026-12-03T10:00:30Z",
  started_at: "2026-12-03T10:01:00Z",
  finished_at: "2026-12-03T10:02:00Z",
  can_undo: false,
  ...over,
});

function renderPage(path = "/actions") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <Actions />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function setup(o: { settings?: unknown; pending?: unknown[]; runs?: unknown[]; run?: unknown } = {}) {
  vi.mocked(actionsApi.settings).mockResolvedValue({ data: (o.settings ?? settings()) as never });
  vi.mocked(actionsApi.runs).mockResolvedValue({ data: (o.runs ?? []) as never });
  vi.mocked(actionsApi.run).mockResolvedValue({ data: (o.run ?? run()) as never });
  vi.mocked(api.pendingActions).mockResolvedValue({ data: (o.pending ?? []) as never });
}

beforeEach(() => {
  vi.clearAllMocks();
  authz.role = "pki-admin";
  authz.principal = "alice";
});

describe("Actions banner", () => {
  it("says actions are off by default and links to settings", async () => {
    setup();
    renderPage();
    expect(await screen.findByText("Actions are off.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open settings" })).toHaveAttribute("href", "#actions-settings");
  });

  it("says actions are on for the tenant", async () => {
    setup({ settings: settings({ tenant_enabled: true }) });
    renderPage();
    expect(await screen.findByText("Actions are on for this tenant.")).toBeInTheDocument();
  });

  it("shows the kill switch as an alert", async () => {
    setup({ settings: settings({ tenant_enabled: true, kill_switch: true }) });
    renderPage();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Actions are stopped by the kill switch");
  });

  it("shows a banner while a run is in progress", async () => {
    setup({ runs: [run({ state: "running", can_undo: false })] });
    renderPage();
    expect(await screen.findByText("1 run is in progress.")).toBeInTheDocument();
  });

  it("does not show settings or their link to a non-admin", async () => {
    authz.role = "pki-operator";
    vi.mocked(actionsApi.settings).mockRejectedValue(Object.assign(new Error("denied"), { status: 403 }));
    vi.mocked(actionsApi.runs).mockResolvedValue({ data: [] });
    vi.mocked(api.pendingActions).mockResolvedValue({ data: [] });
    renderPage();
    expect(await screen.findByText(/Actions status: not shown/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Open settings" })).not.toBeInTheDocument();
    expect(screen.queryByText("Allow actions for this tenant")).not.toBeInTheDocument();
  });
});

describe("pending proposals", () => {
  it("shows the plan with hash, before and after, calls, undo and warning", async () => {
    const warned = plan({ after: { rotation: "enabled", warning: "cannot_confirm_writers_can_use_key" } });
    setup({ pending: [pendingRow({ params: { plan: warned, plan_hash: HASH } })] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Review plan" }));
    expect(screen.getByTestId("plan-hash")).toHaveTextContent(HASH);
    expect(screen.getByRole("table", { name: "State before and after the change" })).toBeInTheDocument();
    expect(screen.getByText("EnableKeyRotation")).toBeInTheDocument();
    expect(screen.getByText("DisableKeyRotation")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Undo calls" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("cannot confirm writers can use key");
    expect(screen.getByText(/Class A/)).toBeInTheDocument();
  });

  it("keeps approve disabled until the plan is shown, then sends the plan hash", async () => {
    setup({ pending: [pendingRow()] });
    vi.mocked(actionsApi.approve).mockResolvedValue({ data: { status: "approved" } });
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("button", { name: "Review plan" });
    expect(screen.queryByRole("button", { name: "Approve this plan" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review plan" }));
    await user.click(screen.getByRole("button", { name: "Approve this plan" }));
    await waitFor(() => expect(actionsApi.approve).toHaveBeenCalledWith("p1", HASH));
  });

  it("requires accepting a plan warning before approving", async () => {
    const warned = plan({ after: { warning: "cannot_confirm_writers_can_use_key" } });
    setup({ pending: [pendingRow({ params: { plan: warned, plan_hash: HASH } })] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Review plan" }));
    const approve = screen.getByRole("button", { name: "Approve this plan" });
    expect(approve).toBeDisabled();
    await user.click(screen.getByLabelText("I have read the warning and accept it"));
    expect(approve).toBeEnabled();
  });

  it("tells the proposer why they cannot approve", async () => {
    authz.principal = "bob";
    setup({ pending: [pendingRow()] });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Review plan" }));
    expect(screen.getByText(/second person has to approve/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve this plan" })).toBeDisabled();
  });

  it("shows the API's refusal message as given", async () => {
    const msg = "the plan changed since it was proposed or differs from the hash you approved";
    setup({ pending: [pendingRow()] });
    vi.mocked(actionsApi.approve).mockRejectedValue(new Error(msg));
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: "Review plan" }));
    await user.click(screen.getByRole("button", { name: "Approve this plan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(msg);
  });

  it("shows a Preview badge on Azure proposals", async () => {
    const az = plan({ resource: { source_id: "s2", kind: "azure_key_vault_key", id: "k" } });
    setup({ pending: [pendingRow({ params: { plan: az, plan_hash: HASH } })] });
    renderPage();
    const row = (await screen.findByRole("button", { name: "Review plan" })).closest("li")!;
    expect(within(row).getByText("Preview")).toBeInTheDocument();
  });

  it.each([
    ["access.stepdown.apply", undefined, true],
    ["access.credential.retire", undefined, true],
    ["access.credential.rotate", "ssh_key", true],
    ["access.credential.rotate", "password", true],
    ["access.credential.rotate", "approle", false],
  ])("labels a %s proposal (%s) Preview: %s", async (type, kind, preview) => {
    const p = plan({
      action_type: type,
      class: "B",
      resource: { source_id: "c1", kind: "outbound_credential", id: "c1" },
      before: kind ? { kind } : {},
    });
    setup({ pending: [pendingRow({ action_type: type, params: { plan: p, plan_hash: HASH } })] });
    renderPage();
    const row = (await screen.findByRole("button", { name: "Review plan" })).closest("li")!;
    expect(within(row).queryAllByText("Preview").length > 0).toBe(preview);
  });

  it.each([true, false])("shows the hub's Preview label on a run: %s", async (preview) => {
    setup({ runs: [run({ action_type: "access.stepdown.apply", preview })] });
    renderPage();
    const row = (await screen.findByRole("button", { name: /Timeline for/ })).closest("tr")!;
    expect(within(row).queryByText("Preview") !== null).toBe(preview);
  });
});

describe("runs", () => {
  it("lists every run state with a text label", async () => {
    const states = [
      "approved", "running", "verifying", "done", "rolling_back",
      "rolled_back", "needs_attention", "precondition_failed", "cancelled",
    ];
    setup({ runs: states.map((s, i) => run({ id: `r${i}`, state: s })) });
    renderPage();
    const table = await screen.findByRole("table", { name: "Action runs" });
    for (const l of [
      "Approved", "Running", "Verifying", "Done", "Rolling back",
      "Rolled back", "Needs attention", "Precondition failed", "Cancelled",
    ]) {
      expect(within(table).getByText(l)).toBeInTheDocument();
    }
  });

  it("shows steps and a failed verify in the timeline, with no undo button", async () => {
    setup({
      runs: [run({ state: "rolled_back" })],
      run: run({
        state: "rolled_back",
        verify: { ok: false, mismatches: ["rotation"] },
        undo: [{ phase: "undo", n: 1, state: "ok" }],
      }),
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Timeline for/ }));
    const tl = await screen.findByRole("list", { name: "Run timeline" });
    expect(within(tl).getByText("Step 1: ok")).toBeInTheDocument();
    expect(within(tl).getByText("Verify failed: rotation differ")).toBeInTheDocument();
    expect(within(tl).getByText("Undo step 1: ok")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Undo" })).not.toBeInTheDocument();
  });

  it("offers Undo only when can_undo, and proposes it", async () => {
    setup({
      runs: [run({ can_undo: true })],
      run: run({ can_undo: true, undoable_until: "2026-12-04T10:00:00Z" }),
    });
    vi.mocked(actionsApi.undo).mockResolvedValue({
      data: { run_id: "r1", pending_action_id: "p9", plan_hash: "b".repeat(64) },
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Timeline for/ }));
    await user.click(await screen.findByRole("button", { name: "Undo" }));
    await waitFor(() => expect(actionsApi.undo).toHaveBeenCalledWith("r1"));
    expect(await screen.findByText(/Undo proposal p9 is waiting for approval/)).toBeInTheDocument();
  });
});

describe("propose a fix", () => {
  it("dry runs, tests write access, then proposes; propose waits for the dry run", async () => {
    setup();
    vi.mocked(actionsApi.suggestions).mockResolvedValue({
      data: [{
        type: "crypto.key.enable_rotation", asset_id: "a1", source_id: "s1",
        resource_id: "k", finding_code: "key_rotation_disabled", rationale: "Rotation is disabled",
      }],
    });
    vi.mocked(actionsApi.dryRun).mockResolvedValue({
      data: { plan: plan(), plan_hash: HASH, suggested: true, finding_code: "key_rotation_disabled" },
    });
    vi.mocked(actionsApi.testWriteAccess).mockResolvedValue({
      data: { state: "wider", extra: ["kms:ScheduleKeyDeletion"] },
    });
    vi.mocked(actionsApi.propose).mockResolvedValue({ data: { id: "p2" } as never });
    const user = userEvent.setup();
    renderPage("/actions?asset=a1");
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "Propose" })).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: "Dry run" }));
    expect(await within(dialog).findByTestId("plan-hash")).toHaveTextContent(HASH);
    await user.click(within(dialog).getByRole("button", { name: "Test write access" }));
    expect(await within(dialog).findByText(/Wider: the write identity can do more/)).toBeInTheDocument();
    expect(within(dialog).getByText(/kms:ScheduleKeyDeletion/)).toBeInTheDocument();
    expect(actionsApi.testWriteAccess).toHaveBeenCalledWith("s1");
    await user.click(within(dialog).getByRole("button", { name: "Propose" }));
    await waitFor(() =>
      expect(actionsApi.propose).toHaveBeenCalledWith("a1", "crypto.key.enable_rotation", "Rotation is disabled"),
    );
    expect(await within(dialog).findByText("Proposal filed")).toBeInTheDocument();
  });

  it("shows a not_enabled refusal as given", async () => {
    setup();
    vi.mocked(actionsApi.suggestions).mockResolvedValue({ data: [] });
    vi.mocked(actionsApi.dryRun).mockRejectedValue(new Error("actions are not enabled for this source: turn on the source switch"));
    const user = userEvent.setup();
    renderPage("/actions?asset=a1");
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Dry run" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("turn on the source switch");
  });
});

describe("settings", () => {
  it("lets an admin change the tenant switch and a credential reference, with a Preview badge on Azure", async () => {
    setup();
    vi.mocked(actionsApi.updateSettings).mockResolvedValue({ data: {} });
    const user = userEvent.setup();
    renderPage();
    const sw = await screen.findByLabelText("Allow actions for this tenant");
    await user.click(sw);
    expect(actionsApi.updateSettings).toHaveBeenCalledWith({ tenant_enabled: true });
    const ref = screen.getByLabelText("Write credential reference for prod-aws");
    expect(ref).toHaveValue("kv/aws-write");
    await user.clear(ref);
    await user.type(ref, "kv/aws-write-2");
    await user.click(screen.getAllByRole("button", { name: "Save reference" })[0]);
    expect(actionsApi.updateSettings).toHaveBeenCalledWith({
      sources: [{ source_id: "s1", write_credential_ref: "kv/aws-write-2" }],
    });
    const azure = screen.getByText("prod-azure").closest("div")!;
    expect(within(azure).getByText("Preview")).toBeInTheDocument();
  });

  it("never renders a credential value, even if one slipped into a response", async () => {
    const leaky = settings({
      sources: [{
        source_id: "s1", name: "prod-aws", provider: "aws", enabled: true,
        write_credential_ref: "kv/aws-write", secret: "AKIA-SUPER-SECRET-VALUE",
      }],
    });
    setup({ settings: leaky, pending: [pendingRow()], runs: [run()] });
    const user = userEvent.setup();
    renderPage();
    await screen.findByLabelText("Write credential reference for prod-aws");
    await user.click(screen.getByRole("button", { name: "Review plan" }));
    expect(document.body.innerHTML).not.toContain("AKIA-SUPER-SECRET-VALUE");
    expect(document.body.innerHTML).toContain("kv/aws-write");
  });
});

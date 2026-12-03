import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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

import HostEncryption from "../pages/HostEncryption";
import { HostEncryptionPanel } from "../components/HostEncryptionPanel";
import { api } from "../lib/api";
import { navSections } from "../lib/nav";
import type { AgentInfo } from "../lib/models";

type A = Record<string, unknown>;
const asset = (id: string, subtype: string, extra: A = {}) => ({
  id,
  source_id: "s1",
  kind: "protected_resource",
  subtype,
  native_id: id,
  name: id,
  ...extra,
});

const ASSETS: Record<string, A[]> = {
  "host-volume": [
    asset("/data", "host-volume", {
      name: "/data",
      encryption: "none",
      attributes: { role: "data" },
    }),
    asset("/", "host-volume", {
      name: "/",
      encryption: "host_fde",
      finding_count: 1,
      top_severity: "medium",
      attributes: {
        role: "os",
        layer_format: "luks2",
        cipher: "aes-xts-plain64",
        key_bits: 512,
        unlock: ["passphrase", "tpm"],
      },
    }),
    asset("/mnt/x", "host-volume", {
      name: "/mnt/x",
      encryption: "unknown",
      attributes: { role: "data", unknown_reason: "no permission to read the device" },
    }),
  ],
  "host-swap": [
    asset("swap/0", "host-swap", { name: "/dev/sda2", encryption: "none", attributes: {} }),
  ],
  "luks-volume-key": [
    asset("k1", "luks-volume-key", {
      kind: "key",
      name: "luks2 1234abcd",
      attributes: { cipher: "aes-xts-plain64", key_bits: 512, kdf: ["slot0:argon2id:m=1024KiB"] },
    }),
  ],
  "db-postgres": [
    asset("db1", "db-postgres", {
      name: "postgres:5432",
      encryption: "none",
      finding_count: 1,
      top_severity: "high",
      attributes: {
        port: 5432,
        data_dir: "/var/lib/postgresql",
        native_encryption: "off",
        key_manager: "none",
        volume_encryption: "none",
      },
    }),
  ],
  "k8s-cluster": [
    asset("c1", "k8s-cluster", {
      name: "control plane (static_pod)",
      encryption: "none",
      attributes: { secrets_first_provider: "identity", source: "static_pod" },
    }),
    asset("c2", "k8s-cluster", {
      name: "prod-eks",
      encryption: "kms",
      attributes: { managed: true, provider: "aws-eks", secrets_encryption: "kms" },
    }),
  ],
  "vault-server": [
    asset("v1", "vault-server", {
      attributes: { server_kind: "vault", version: "1.15.0", seal_type: "shamir", seal_threshold: 1, seal_shares: 1, storage_type: "raft", audit_devices: 0 },
    }),
  ],
  "vault-kv2-secret": [
    asset("p1", "vault-kv2-secret", { kind: "secret", attributes: { last_changed_at: "2020-01-02T00:00:00Z" } }),
    asset("p2", "vault-kv2-secret", { kind: "secret", attributes: { last_changed_at: "2024-05-05T00:00:00Z" } }),
  ],
  "vault-transit-key": [
    asset("t1", "vault-transit-key", {
      kind: "key",
      name: "orders",
      algorithm: "AES",
      strength_bits: 256,
      attributes: { exportable: true },
    }),
  ],
};

const AGENTS = [
  {
    id: "g1",
    name: "lab-host",
    type: "linux",
    host_report: {
      posture_known: true,
      storage_status: "ok",
      headers_status: "ok",
      files: [
        { path: "/etc/ssl/private/a.key", kind: "key", key_protection: "none", findings: ["KEYFILE_UNENCRYPTED: path=/etc/ssl/private/a.key"] },
        { path: "/opt/app/b.key", kind: "key", key_protection: "pem_legacy", key_protection_detail: "AES-128-CBC", findings: ["KEYFILE_LEGACY_PEM_ENCRYPTION: path=x"] },
        { path: "/opt/app/store.p12", kind: "p12", keystore: { format: "pkcs12", mac_algorithm: "sha1", mac_iterations: 1, default_password: true }, findings: ["KEYSTORE_DEFAULT_PASSWORD: path=x"] },
        { path: "/etc/plain.conf", kind: "config" },
      ],
    },
  },
  { id: "g2", name: "off-host", type: "linux", host_report: { posture_known: true, storage_status: "disabled" } },
  { id: "g3", name: "refused-host", type: "linux", host_report: { posture_known: true, storage_status: "ok", headers_status: "not_permitted" } },
] as unknown as AgentInfo[];

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.cryptoSummary).mockResolvedValue({
    data: {
      host_encryption: {
        volumes: { total: 3, encrypted: 1, unencrypted: 2, unknown: 1 },
        databases: { total: 1, no_encryption_at_rest: 1 },
        kubernetes: { clusters: 2, secrets_not_encrypted: 1 },
        vault_servers: 1,
        findings_by_severity: { high: 3, medium: 1 },
      },
    },
  } as never);
  vi.mocked(api.cryptoSources).mockResolvedValue({
    data: [
      { id: "s1", name: "lab-host (linux)", provider: "host" },
      { id: "s2", name: "other", provider: "host" },
    ],
  } as never);
  vi.mocked(api.cryptoAssets).mockImplementation((async (q: { subtype?: string }) => ({
    data: { assets: ASSETS[q.subtype ?? ""] ?? [] },
  })) as never);
  vi.mocked(api.agents).mockResolvedValue({ agents: AGENTS } as never);
});

const openTab = async (name: string) => {
  await userEvent.click(await screen.findByRole("tab", { name }));
};

describe("Host encryption page", () => {
  it("shows the macOS note only, the summary strip and findings by severity", async () => {
    wrap(<HostEncryption />);
    expect(await screen.findByTestId("macos-preview-note")).toBeInTheDocument();
    expect(screen.queryByText("Preview")).toBeNull();
    const totals = await screen.findByRole("region", { name: "Host encryption totals" });
    await waitFor(() =>
      expect(within(totals).getByRole("button", { name: /Hosts with unencrypted data volumes/ })).toHaveTextContent("2"),
    );
    expect(within(totals).getByRole("button", { name: /Databases with no encryption at rest/ })).toHaveTextContent("1");
    expect(within(totals).getByRole("button", { name: /plain text/ })).toHaveTextContent("1");
    expect(within(totals).getByRole("button", { name: /Vault servers/ })).toHaveTextContent("1");
    expect(totals).toHaveTextContent("Open host encryption findings");
  });

  it("offers the five tabs", async () => {
    wrap(<HostEncryption />);
    for (const n of ["Disks", "Databases", "Key files", "Kubernetes", "Secret managers"])
      expect(await screen.findByRole("tab", { name: n })).toBeInTheDocument();
  });

  it("Disks: shows unknown as Unknown with its reason, never as Not encrypted", async () => {
    wrap(<HostEncryption />);
    const table = await screen.findByRole("table", { name: "Volumes of lab-host (linux)" });
    const rows = within(table).getAllByRole("row");
    const row = (mount: string) => rows.find((r) => within(r).queryByText(mount)) as HTMLElement;

    const unknown = row("/mnt/x");
    expect(within(unknown).getByText("Unknown", { selector: "span, div" })).toBeInTheDocument();
    expect(within(unknown).getByText("no permission to read the device")).toBeInTheDocument();
    expect(within(unknown).queryByText("Not encrypted")).toBeNull();

    expect(within(row("/data")).getByText("Not encrypted")).toBeInTheDocument();
    const root = row("/");
    expect(within(root).getByText("Encrypted")).toBeInTheDocument();
    expect(within(root).getByText("LUKS2")).toBeInTheDocument();
    expect(within(root).getByText("aes-xts-plain64")).toBeInTheDocument();
    expect(within(root).getByText("512 bits")).toBeInTheDocument();
    expect(within(root).getByText("Passphrase, TPM")).toBeInTheDocument();
    expect(within(row("swap: /dev/sda2")).getByText("Not encrypted")).toBeInTheDocument();

    const keys = screen.getByRole("table", { name: "Volume keys" });
    expect(within(keys).getByText("argon2id")).toBeInTheDocument();
  });

  it("Disks: lists hosts that have not opted in with the steps", async () => {
    wrap(<HostEncryption />);
    expect(
      await screen.findByText("Hosts that have not opted in to reading disk headers"),
    ).toBeInTheDocument();
    expect(screen.getByText("off-host")).toBeInTheDocument();
    expect(screen.getByText("refused-host")).toBeInTheDocument();
    expect(screen.queryByText("lab-host")).toBeNull();
    expect(screen.getByText("KRYPTKEEPER_STORAGE_POSTURE=true")).toBeInTheDocument();
    expect(screen.getByText(/kryptkeeper-agent --generate-storage-sudoers/)).toBeInTheDocument();
    expect(screen.getByText("NoNewPrivileges=false")).toBeInTheDocument();
  });

  it("Databases tab", async () => {
    wrap(<HostEncryption />);
    await openTab("Databases");
    const t = await screen.findByRole("table", { name: "Databases on hosts" });
    expect(within(t).getByText("PostgreSQL")).toBeInTheDocument();
    expect(within(t).getByText("5432")).toBeInTheDocument();
    expect(within(t).getByText("/var/lib/postgresql")).toBeInTheDocument();
    expect(within(t).getByText("Off")).toBeInTheDocument();
    expect(within(t).getByText("None")).toBeInTheDocument();
  });

  it("Key files tab reads agent host reports and notes agent-only coverage", async () => {
    wrap(<HostEncryption />);
    await openTab("Key files");
    expect(await screen.findByText(/Only hosts that run an agent are covered in 1.6/)).toBeInTheDocument();
    const t = await screen.findByRole("table", { name: "Key files and keystores" });
    expect(within(t).getByText("/etc/ssl/private/a.key")).toBeInTheDocument();
    expect(within(t).getByText("KEYFILE_UNENCRYPTED")).toBeInTheDocument();
    expect(within(t).getByText("Legacy PEM encryption")).toBeInTheDocument();
    expect(within(t).getByText("AES-128-CBC")).toBeInTheDocument();
    expect(within(t).getByText("KEYSTORE_DEFAULT_PASSWORD")).toBeInTheDocument();
    expect(within(t).getByText("Default password")).toBeInTheDocument();
    expect(within(t).queryByText("/etc/plain.conf")).toBeNull();
  });

  it("Kubernetes tab separates self-managed and managed clusters", async () => {
    wrap(<HostEncryption />);
    await openTab("Kubernetes");
    const t = await screen.findByRole("table", { name: "Kubernetes clusters" });
    expect(within(t).getByText("Self-managed")).toBeInTheDocument();
    expect(within(t).getByText("Plain text")).toBeInTheDocument();
    expect(within(t).getByText("identity (plain text)")).toBeInTheDocument();
    expect(within(t).getByText("aws-eks")).toBeInTheDocument();
    expect(within(t).getByText("Customer KMS key")).toBeInTheDocument();
  });

  it("Secret managers tab shows servers, secret counts with the oldest, and transit keys", async () => {
    wrap(<HostEncryption />);
    await openTab("Secret managers");
    const servers = await screen.findByRole("table", { name: "Vault and OpenBao servers" });
    expect(within(servers).getByText("shamir")).toBeInTheDocument();
    expect(within(servers).getByText("1 of 1")).toBeInTheDocument();
    const secrets = screen.getByRole("table", { name: "Stored secrets by manager" });
    const kv = within(secrets).getByText("Vault and OpenBao KV secrets").closest("tr") as HTMLElement;
    expect(within(kv).getByText("2")).toBeInTheDocument();
    expect(kv.textContent).toContain("2020");
    const transit = screen.getByRole("table", { name: "Vault transit keys" });
    expect(within(transit).getByText("orders")).toBeInTheDocument();
    expect(within(transit).getByText("Yes")).toBeInTheDocument();
  });

  it("shows empty states when nothing was reported", async () => {
    vi.mocked(api.cryptoAssets).mockResolvedValue({ data: { assets: [] } } as never);
    vi.mocked(api.agents).mockResolvedValue({ agents: [] } as never);
    wrap(<HostEncryption />);
    expect(await screen.findByText("No volumes yet")).toBeInTheDocument();
    await openTab("Databases");
    expect(await screen.findByText("No databases yet")).toBeInTheDocument();
    await openTab("Key files");
    expect(await screen.findByText("No key file facts yet")).toBeInTheDocument();
    await openTab("Kubernetes");
    expect(await screen.findByText("No clusters yet")).toBeInTheDocument();
    await openTab("Secret managers");
    expect(await screen.findByText("No secret managers yet")).toBeInTheDocument();
  });
});

describe("Host encryption panel", () => {
  it("lists only this host's volumes and omits the steps once opted in", async () => {
    vi.mocked(api.cryptoAssets).mockImplementation((async (q: { subtype?: string }) => ({
      data: {
        assets: [
          ...(ASSETS[q.subtype ?? ""] ?? []),
          ...(q.subtype === "host-volume"
            ? [asset("/other", "host-volume", { source_id: "s2", name: "/other", encryption: "none" })]
            : []),
        ],
      },
    })) as never);
    wrap(<HostEncryptionPanel agent={AGENTS[0]} />);
    const t = await screen.findByRole("table", { name: "Volumes of lab-host" });
    expect(within(t).getByText("/data")).toBeInTheDocument();
    expect(within(t).queryByText("/other")).toBeNull();
    expect(screen.getByTestId("macos-preview-note")).toBeInTheDocument();
    expect(screen.queryByText("Preview")).toBeNull();
    expect(screen.queryByText("To opt a host in")).toBeNull();
  });

  it.each([
    ["disabled", AGENTS[1]],
    ["not_permitted", AGENTS[2]],
  ])("shows the opt-in steps when the root half is %s", async (_s, agent) => {
    wrap(<HostEncryptionPanel agent={agent} />);
    expect(await screen.findByText("To opt a host in")).toBeInTheDocument();
    expect(screen.getByText("KRYPTKEEPER_STORAGE_POSTURE=true")).toBeInTheDocument();
    expect(screen.getByText(/--generate-storage-sudoers/)).toBeInTheDocument();
    expect(screen.getByText("NoNewPrivileges=false")).toBeInTheDocument();
    expect(await screen.findByText(/No volumes reported by this host yet/)).toBeInTheDocument();
  });
});

describe("navigation", () => {
  it("lists Host encryption in the Crypto estate group", () => {
    const group = navSections.find((s) => s.label === "Crypto estate");
    expect(group?.items.map((i) => [i.to, i.label])).toContainEqual([
      "/host-encryption",
      "Host encryption",
    ]);
  });
});

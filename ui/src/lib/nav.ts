import type { ComponentType } from "react";
import {
  LayoutDashboard,
  ShieldCheck,
  Building2,
  FileCheck2,
  Radar,
  Bell,
  History as HistoryIcon,
  Search as SearchIcon,
  BookOpen,
  Users as UsersIcon,
  BarChart2,
  Cpu,
  KeyRound,
  TrendingUp,
  Calendar,
  RotateCcw,
  ClipboardList,
  Gavel,
  AlertTriangle,
  Stamp,
  Settings as SettingsIcon,
  FileSignature,
  Workflow,
  Gauge,
  ShieldAlert,
  Fingerprint,
  Building,
  PlugZap,
  Wrench,
  Puzzle,
  Plug,
  CalendarClock,
  Cloud,
  Database,
  ArrowRightLeft,
  Layers,
  Bot,
  Network,
  Terminal,
  FilePlus2,
  ListChecks,
  LockKeyhole,
  Cable,
  FileCode2,
  Bluetooth,
  HardDrive,
  SlidersHorizontal,
} from "lucide-react";
import {
  canManageUsers,
  canReadKeyInventory,
  canReadOperationalSummaries,
} from "./auth";
import { canManageEnrollment } from "./enrollmentApi";

export type NavIcon = ComponentType<{ size?: number; className?: string }>;

export type NavPermission = (role?: string, scopes?: string[]) => boolean;

// Deployment flags that gate whole nav items. An unknown flag counts as off
// so an item never flashes in while the flag is still loading.
export type NavFlags = { multiTenancy?: boolean };

export type NavItem = {
  to: string;
  label: string;
  icon: NavIcon;
  // Absent means visible to every authenticated principal — matches today's
  // behaviour for pages whose own view is open to all roles and only their
  // action buttons gate on canManage*. Only present for nav items whose
  // underlying page already restricts the whole thing to a permission.
  permission?: NavPermission;
  // Hidden unless the named deployment flag is explicitly true.
  requiresFlag?: keyof NavFlags;
};

export type NavSection = {
  label: string;
  items: NavItem[];
};

// Grouped by what someone is trying to DO, not by what kind of object a
// page happens to show. The old shape sorted by system area, which is why
// "System" ended up holding Alerts, Users, Agents and Settings together —
// eleven unrelated items nobody could predict the contents of.
//
// Order follows how often each group is reached. Certificates sits right after
// Today because the certificate inventory is the most visited screen for every
// role and, placed after Automation and Connect, it landed below the fold of a
// 900px-tall sidebar. The crypto estate follows it (2.0 relaunched the product
// as crypto posture); Evidence is the reporting user's home.
export const navSections: NavSection[] = [
  {
    label: "Today",
    items: [
      { to: "/", label: "What needs a human", icon: LayoutDashboard },
      { to: "/inbox", label: "Approvals inbox", icon: Stamp },
      { to: "/alerts", label: "Alerts", icon: Bell },
      { to: "/search", label: "Search", icon: SearchIcon },
      { to: "/reports/anomalies", label: "Anomalies", icon: ShieldAlert },
      {
        to: "/ct-findings",
        label: "CT Findings",
        icon: ShieldAlert,
        permission: canReadOperationalSummaries,
      },
    ],
  },
  {
    label: "Certificates",
    items: [
      { to: "/certificates", label: "Certificates", icon: ShieldCheck },
      { to: "/cas", label: "Certificate Authorities", icon: Building2 },
      { to: "/templates", label: "Templates", icon: FileCheck2 },
      { to: "/discovery", label: "Discovery", icon: Radar },
      { to: "/ssh-certificates", label: "SSH Certificates", icon: Terminal },
      { to: "/code-signing", label: "Code Signing", icon: FileSignature },
      { to: "/keys", label: "Key Management", icon: KeyRound },
      {
        to: "/ceremonies",
        label: "Key Ceremonies",
        icon: Gavel,
        permission: (role) => role === "pki-admin",
      },
    ],
  },
  {
    // The 2.0 product is crypto posture, so its inventory sits right under
    // certificates instead of below Evidence and Analysis. Sources comes first:
    // on an empty hub it is where everything else on this list starts.
    label: "Crypto estate",
    items: [
      {
        to: "/crypto-sources",
        label: "Sources",
        icon: Cable,
        permission: canReadKeyInventory,
      },
      {
        to: "/inventory/keys",
        label: "Keys",
        icon: Cloud,
        permission: canReadKeyInventory,
      },
      {
        to: "/data-encryption",
        label: "Data Encryption",
        icon: LockKeyhole,
        permission: canReadKeyInventory,
      },
      {
        to: "/host-encryption",
        label: "Host encryption",
        icon: HardDrive,
        permission: canReadKeyInventory,
      },
      {
        to: "/code",
        label: "Code",
        icon: FileCode2,
        permission: canReadKeyInventory,
      },
      {
        to: "/bluetooth",
        label: "Bluetooth",
        icon: Bluetooth,
        permission: canReadKeyInventory,
      },
      {
        to: "/actions",
        label: "Actions",
        icon: Wrench,
        permission: canReadKeyInventory,
      },
      {
        to: "/crypto-policy",
        label: "Policy",
        icon: SlidersHorizontal,
        permission: canReadKeyInventory,
      },
    ],
  },
  {
    label: "Automation",
    items: [
      { to: "/automation", label: "Automation", icon: Workflow },
      { to: "/targets", label: "Targets", icon: PlugZap },
      { to: "/targets/setup", label: "Target Setup", icon: Wrench },
      { to: "/targets/renewal-policy", label: "Renewal Policy", icon: CalendarClock },
      {
        to: "/renewal/rollout-groups",
        label: "Rollout Groups",
        icon: Layers,
        permission: (role) => role === "pki-admin",
      },
      { to: "/delivery-plugins", label: "Delivery Plugins", icon: Puzzle },
      { to: "/agents", label: "Agents", icon: Cpu },
    ],
  },
  {
    // Split from Automation when v0.14 (Enrollment) and v0.15 (Rollout
    // Groups) together pushed it past the 8-item scan limit.
    label: "Connect",
    items: [
      { to: "/issuers", label: "Issuers", icon: Plug },
      { to: "/acme", label: "ACME", icon: Plug, permission: canManageUsers },
      { to: "/enrollment", label: "Enrollment Protocols", icon: Plug, permission: canManageEnrollment },
      {
        to: "/integrations",
        label: "Integrations",
        icon: Plug,
        permission: canReadOperationalSummaries,
      },
    ],
  },
  {
    label: "Analysis",
    items: [
      { to: "/crypto-posture", label: "Crypto Posture", icon: BarChart2 },
      { to: "/reports/pqc-migration", label: "PQC Migration", icon: TrendingUp },
      { to: "/reports/algorithm-sunset", label: "Algorithm Sunset", icon: AlertTriangle },
      { to: "/reports/expiry-timeline", label: "Expiry Timeline", icon: Calendar },
      { to: "/reports/ca-health", label: "CA Health", icon: Gavel },
      { to: "/reports/issuance-velocity", label: "Issuance Velocity", icon: TrendingUp },
      { to: "/reports/revocation-activity", label: "Revocation Activity", icon: RotateCcw },
    ],
  },
  {
    label: "Evidence",
    items: [
      { to: "/reports/slo", label: "SLOs", icon: Gauge },
      { to: "/reports/compliance-evidence", label: "Compliance Evidence", icon: BookOpen },
      { to: "/reports/key-custody", label: "Key Custody", icon: KeyRound, permission: (role) => role === "pki-admin" },
      {
        to: "/audit",
        label: "Audit Log",
        icon: ShieldAlert,
        permission: canReadOperationalSummaries,
      },
      { to: "/reports/change-audit", label: "Change Audit", icon: ClipboardList },
      { to: "/history", label: "History", icon: HistoryIcon },
      { to: "/blast-radius", label: "Blast Radius", icon: Network },
    ],
  },
  {
    label: "Access",
    items: [
      { to: "/nhi", label: "Machine Identities", icon: Bot },
      { to: "/spiffe", label: "SPIFFE", icon: Fingerprint },
      {
        to: "/automation-accounts",
        label: "Automation accounts",
        icon: Bot,
        permission: canReadKeyInventory,
      },
      {
        to: "/privilege-plan",
        label: "Privilege plan",
        icon: ListChecks,
        permission: canReadKeyInventory,
      },
    ],
  },
  {
    label: "Administration",
    items: [
      { to: "/users", label: "Users", icon: UsersIcon, permission: canManageUsers },
      { to: "/access-review", label: "Access Review", icon: ClipboardList, permission: canManageUsers },
      {
        to: "/tenants",
        label: "Tenants",
        icon: Building,
        requiresFlag: "multiTenancy",
      },
      { to: "/policies", label: "Policies", icon: ShieldCheck, permission: canManageUsers },
      { to: "/roles", label: "Roles", icon: KeyRound, permission: canManageUsers },
      { to: "/inventory-sources", label: "Inventory Sources", icon: Database },
      { to: "/migration", label: "Migration", icon: ArrowRightLeft },
      { to: "/settings", label: "Settings", icon: SettingsIcon },
    ],
  },
];

// Groups open on first visit. The rest start folded so the sidebar fits a
// 900px screen; a folded group opens by itself while one of its pages is
// showing, and the operator's own choice is remembered.
export const navOpenByDefault = new Set(["Today", "Certificates", "Crypto estate"]);

// W33-22: the requester role is an app owner's, not an operator's. It sees
// exactly two items; every other nav entry is hidden regardless of scopes.
export const isRequesterOnly = (role?: string) => (role ?? "").trim() === "requester";

export const requesterNavSections: NavSection[] = [
  {
    label: "Requests",
    items: [
      { to: "/certificates/issue", label: "Request", icon: FilePlus2 },
      { to: "/my-requests", label: "My Requests", icon: ListChecks },
    ],
  },
];

/**
 * Filters nav sections down to what `role`/`scopes` may see, dropping items
 * gated by a permission the principal lacks and dropping any section left
 * with no items. `role`/`scopes` undefined (auth still loading, or failed)
 * default-denies every gated item rather than flashing them.
 */
export function filterNavSections(
  sections: NavSection[],
  role?: string,
  scopes?: string[],
  flags: NavFlags = {},
): NavSection[] {
  if (isRequesterOnly(role)) return requesterNavSections;
  return sections
    .map((section) => ({
      ...section,
      items: section.items.filter(
        (item) =>
          (!item.permission || item.permission(role, scopes)) &&
          (!item.requiresFlag || flags[item.requiresFlag] === true),
      ),
    }))
    .filter((section) => section.items.length > 0);
}

// Whether one of the section's pages is the one showing. "/" only matches
// itself; every other item also matches its sub-routes (/certificates/abc).
export function sectionHoldsPath(section: NavSection, pathname: string): boolean {
  return section.items.some((i) =>
    i.to === "/" ? pathname === "/" : pathname === i.to || pathname.startsWith(`${i.to}/`),
  );
}

const NAV_OPEN_KEY = "kk_nav_open";

// The operator's open/folded choice per group label. Anything unreadable
// falls back to the defaults rather than folding every group.
export function loadNavOpen(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): Record<string, boolean> {
  try {
    const raw = storage?.getItem(NAV_OPEN_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return Object.fromEntries(
        Object.entries(parsed as Record<string, unknown>).filter(([, v]) => typeof v === "boolean"),
      ) as Record<string, boolean>;
    }
  } catch {
    // fall through to the defaults
  }
  return {};
}

export function saveNavOpen(
  open: Record<string, boolean>,
  storage: Pick<Storage, "setItem"> | undefined = globalThis.localStorage,
): void {
  try {
    storage?.setItem(NAV_OPEN_KEY, JSON.stringify(open));
  } catch {
    // private mode or a full quota: the choice just is not remembered
  }
}

export function isSectionOpen(label: string, saved: Record<string, boolean>): boolean {
  return saved[label] ?? navOpenByDefault.has(label);
}

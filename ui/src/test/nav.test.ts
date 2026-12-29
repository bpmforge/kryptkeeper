import { describe, expect, it } from "vitest";
import {
  filterNavSections,
  isRequesterOnly,
  isSectionOpen,
  loadNavOpen,
  navSections,
  requesterNavSections,
  saveNavOpen,
  sectionHoldsPath,
} from "../lib/nav";
// ?raw keeps this in Vite's world — no node types needed just to read a file.
import appSource from "../App.tsx?raw";

// The nav was regrouped from 4 groups (max 11 items) to 6 grouped by job.
// A regroup that quietly loses a page still renders fine, so these pin the
// things a reshuffle can break without anyone noticing.

const allItems = navSections.flatMap((s) => s.items);

describe("navigation", () => {
  it("still reaches every page it did before the regroup", () => {
    // The full route set, recorded at the time of the regroup. Adding a
    // page means adding it here deliberately; losing one fails.
    const expected = [
      "/",
      "/inbox",
      "/alerts",
      "/ct-findings",
      "/automation",
      "/targets",
      "/targets/setup",
      "/targets/renewal-policy",
      "/renewal/rollout-groups",
      "/delivery-plugins",
      "/agents",
      "/nhi",
      "/integrations",
      "/issuers",
      "/certificates",
      "/cas",
      "/ceremonies",
      "/keys",
      "/code-signing",
      "/spiffe",
      "/ssh-certificates",
      "/templates",
      "/discovery",
      "/search",
      "/reports/compliance-evidence",
      "/reports/key-custody",
      "/audit",
      "/reports/change-audit",
      "/history",
      "/crypto-posture",
      "/bluetooth",
      "/host-encryption",
      "/actions",
      "/automation-accounts",
      "/privilege-plan",
      "/reports/pqc-migration",
      "/reports/algorithm-sunset",
      "/blast-radius",
      "/reports/expiry-timeline",
      "/reports/anomalies",
      "/reports/ca-health",
      "/reports/slo",
      "/reports/issuance-velocity",
      "/reports/revocation-activity",
      "/inventory/keys",
      "/data-encryption",
      "/code",
      "/crypto-sources",
      "/crypto-policy",
      "/inventory-sources",
      "/acme",
      "/enrollment",
      "/migration",
      "/users",
      "/access-review",
      "/tenants",
      "/policies",
      "/roles",
      "/settings",
    ].sort();
    expect(allItems.map((i) => i.to).sort()).toEqual(expected);
  });

  it("lists no route twice", () => {
    const routes = allItems.map((i) => i.to);
    expect(new Set(routes).size).toBe(routes.length);
  });

  it("points only at routes the app actually registers", () => {
    const app = appSource;
    const registered = new Set(
      [...app.matchAll(/<Route\s+path="([^"]+)"/g)].map((m) => m[1]),
    );
    // index route renders at "/"
    if (app.includes("<Route index")) registered.add("/");
    const missing = allItems
      .map((i) => i.to)
      .filter((to) => !registered.has(to));
    expect(missing, `nav links with no route: ${missing.join(", ")}`).toEqual(
      [],
    );
  });

  it("keeps the permission gates the regroup moved", () => {
    const gated = allItems
      .filter((i) => i.permission)
      .map((i) => i.to)
      .sort();
    expect(gated).toEqual([
      "/access-review",
      "/acme",
      "/actions",
      "/audit",
      "/automation-accounts",
      "/bluetooth",
      "/ceremonies",
      "/code",
      "/crypto-policy",
      "/crypto-sources",
      "/ct-findings",
      "/data-encryption",
      "/enrollment",
      "/host-encryption",
      "/integrations",
      "/inventory/keys",
      "/policies",
      "/privilege-plan",
      "/renewal/rollout-groups",
      "/reports/key-custody",
      "/roles",
      "/users",
    ]);
  });

  it("keeps every group small enough to scan", () => {
    // The old "System" group held 11 unrelated items; that is the failure
    // this guards against, not group count.
    for (const section of navSections) {
      expect(
        section.items.length,
        `${section.label} has ${section.items.length} items`,
      ).toBeLessThanOrEqual(8);
    }
  });

  it("names groups by the job, not by the object type", () => {
    expect(navSections.map((s) => s.label)).toEqual([
      "Today",
      "Certificates",
      "Crypto estate",
      "Automation",
      "Connect",
      "Analysis",
      "Evidence",
      "Access",
      "Administration",
    ]);
  });

  it("groups the crypto estate pages behind the key inventory gate", () => {
    const group = navSections.find((s) => s.label === "Crypto estate");
    expect(group?.items.map((i) => i.to)).toEqual([
      "/crypto-sources",
      "/inventory/keys",
      "/data-encryption",
      "/host-encryption",
      "/code",
      "/bluetooth",
      "/actions",
      "/crypto-policy",
    ]);
    const analysis = navSections.find((s) => s.label === "Analysis");
    expect(analysis?.items.map((i) => i.to)).not.toContain("/inventory/keys");
    const labels = (role: string) =>
      filterNavSections(navSections, role, []).map((s) => s.label);
    expect(labels("pki-viewer")).toContain("Crypto estate");
    expect(labels("service-account")).not.toContain("Crypto estate");
  });

  describe("folding groups", () => {
    const section = (label: string) => navSections.find((s) => s.label === label)!;

    it("opens the everyday groups and folds the rest on first visit", () => {
      const open = navSections.filter((s) => isSectionOpen(s.label, {})).map((s) => s.label);
      expect(open).toEqual(["Today", "Certificates", "Crypto estate"]);
      // What is open at first must fit a 900px sidebar without scrolling.
      const openItems = navSections
        .filter((s) => isSectionOpen(s.label, {}))
        .reduce((n, s) => n + s.items.length, 0);
      expect(openItems).toBeLessThanOrEqual(22);
    });

    it("remembers the operator's choice over the default", () => {
      expect(isSectionOpen("Evidence", { Evidence: true })).toBe(true);
      expect(isSectionOpen("Today", { Today: false })).toBe(false);
    });

    it("knows which group holds the page on screen", () => {
      expect(sectionHoldsPath(section("Today"), "/")).toBe(true);
      expect(sectionHoldsPath(section("Today"), "/certificates")).toBe(false);
      expect(sectionHoldsPath(section("Certificates"), "/certificates/abc123")).toBe(true);
      expect(sectionHoldsPath(section("Automation"), "/targets/setup")).toBe(true);
      expect(sectionHoldsPath(section("Certificates"), "/certificates-old")).toBe(false);
    });

    it("round-trips the saved state and ignores junk", () => {
      const store = new Map<string, string>();
      const storage = {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => void store.set(k, v),
      };
      saveNavOpen({ Evidence: true, Today: false }, storage);
      expect(loadNavOpen(storage)).toEqual({ Evidence: true, Today: false });
      store.set("kk_nav_open", "not json");
      expect(loadNavOpen(storage)).toEqual({});
      store.set("kk_nav_open", JSON.stringify({ Evidence: "yes", Today: false }));
      expect(loadNavOpen(storage)).toEqual({ Today: false });
    });
  });

  describe("Tenants flag", () => {
    const paths = (flags?: { multiTenancy?: boolean }) =>
      filterNavSections(navSections, "pki-admin", [], flags).flatMap((s) =>
        s.items.map((i) => i.to),
      );

    it("hides /tenants by default", () => {
      expect(paths()).not.toContain("/tenants");
      expect(paths({ multiTenancy: false })).not.toContain("/tenants");
    });

    it("shows /tenants when multiTenancy is true", () => {
      expect(paths({ multiTenancy: true })).toContain("/tenants");
    });

    it("flag does not affect other items", () => {
      expect(paths({ multiTenancy: true }).length).toBe(paths().length + 1);
    });
  });
  describe("requester role (W33-22)", () => {
    const paths = (role?: string, scopes: string[] = []) =>
      filterNavSections(navSections, role, scopes, { multiTenancy: true }).flatMap(
        (s) => s.items.map((i) => i.to),
      );

    it("sees exactly Request and My Requests", () => {
      expect(paths("requester")).toEqual(["/certificates/issue", "/my-requests"]);
    });

    it("stays at two items even with broad scopes", () => {
      expect(paths("requester", ["*", "ops:write"])).toEqual([
        "/certificates/issue",
        "/my-requests",
      ]);
    });

    it("only matches the exact role", () => {
      expect(isRequesterOnly("requester")).toBe(true);
      expect(isRequesterOnly(" requester ")).toBe(true);
      expect(isRequesterOnly("pki-operator")).toBe(false);
      expect(isRequesterOnly(undefined)).toBe(false);
    });

    it("leaves pki-admin with the full list", () => {
      expect(paths("pki-admin")).toContain("/users");
      expect(paths("pki-admin")).not.toContain("/my-requests");
    });

    it("points only at registered routes", () => {
      const registered = new Set(
        [...appSource.matchAll(/<Route\s+path="([^"]+)"/g)].map((m) => m[1]),
      );
      for (const item of requesterNavSections.flatMap((s) => s.items)) {
        expect(registered.has(item.to), item.to).toBe(true);
      }
    });
  });
});

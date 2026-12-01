import { describe, expect, it } from "vitest";
import { canReadKeyInventory } from "../lib/auth";

// The Cloud Keys page itself is covered by src/pages/CloudKeys.test.tsx.
describe("canReadKeyInventory", () => {
  it("allows the roles the hub gate allows and refuses the rest", () => {
    for (const r of [
      "viewer",
      "pki-viewer",
      "auditor",
      "pki-operator",
      "pki-admin",
    ]) {
      expect(canReadKeyInventory(r), r).toBe(true);
    }
    for (const r of ["mcp-agent", "service-account", "", undefined]) {
      expect(canReadKeyInventory(r), String(r)).toBe(false);
    }
  });
});

import { describe, expect, it } from "vitest";
import { sourceStatus } from "../lib/cryptoEstate";
import type { CryptoSource } from "../lib/api";

describe("sourceStatus", () => {
  it("says a repository is updated by code scans instead of waiting forever", () => {
    expect(sourceStatus({ provider: "repository", last_status: "" } as CryptoSource).label).toBe("Updated by code scans");
    expect(sourceStatus({ provider: "aws", last_status: "" } as CryptoSource).label).toBe("Waiting for first refresh");
    expect(sourceStatus({ provider: "repository", last_status: "ok" } as CryptoSource).label).toBe("OK");
  });
});

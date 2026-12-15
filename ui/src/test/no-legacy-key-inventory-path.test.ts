import { describe, expect, it } from "vitest";

// W47-01 / W47-12 (D-340, D-377): the console reads GET /api/v1/crypto/assets,
// never the removed 1.2 route. "/inventory/keys" is also the console's own
// page route, so the API path is matched by its API forms only.
const sources = {
  ...import.meta.glob("/src/**/*.{ts,tsx,json}", {
    query: "?raw",
    import: "default",
    eager: true,
  }),
  ...import.meta.glob("/e2e/**/*.ts", {
    query: "?raw",
    import: "default",
    eager: true,
  }),
} as Record<string, string>;
delete sources["/src/test/no-legacy-key-inventory-path.test.ts"];

// The API client, mocks and generated types name API paths without the
// "/api/v1" prefix, so any mention there is the API route.
const API_SIDE = ["/src/lib/api.ts", "/src/mocks/", "/src/generated/"];

describe("old key inventory API path", () => {
  it("scans the ui sources", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50);
    expect(Object.keys(sources)).toContain("/src/lib/api.ts");
    expect(Object.keys(sources)).toContain("/e2e/crypto-estate.spec.ts");
  });

  it("does not appear in ui/src or ui/e2e", () => {
    const hits: string[] = [];
    for (const [file, text] of Object.entries(sources)) {
      const apiSide = API_SIDE.some((m) => file.startsWith(m));
      text.split("\n").forEach((line, i) => {
        if (
          /api\/v1\/inventory\/keys/.test(line) ||
          (apiSide && /inventory\/keys/.test(line))
        )
          hits.push(`${file}:${i + 1}`);
      });
    }
    expect(hits).toEqual([]);
  });
});

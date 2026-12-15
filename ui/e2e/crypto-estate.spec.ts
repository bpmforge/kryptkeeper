// W41-09: Sources -> Cloud Keys -> a key's page -> its protected resource.
// Needs a hub whose crypto inventory can reach an AWS-compatible endpoint
// (moto or LocalStack) holding a KMS key that encrypts an S3 bucket; see
// docs/board/specs/W41-09.md for the environment variables.
import { apiRequest, expect, loginAs, test } from "./fixtures";

const ENDPOINT = process.env.KK_E2E_CRYPTO_ENDPOINT;
const ACCOUNT = process.env.KK_E2E_CRYPTO_ACCOUNT ?? "123456789012";
const SOURCE_NAME = "e2e-crypto-estate";

test.describe("crypto estate", () => {
  test.skip(!ENDPOINT, "KK_E2E_CRYPTO_ENDPOINT is not set");

  test.beforeAll(async ({ request }) => {
    const created = await apiRequest(request, "admin", "POST", "/crypto/sources", {
      provider: "aws",
      name: SOURCE_NAME,
      scope: { regions: ["us-east-1"], services: ["kms", "s3"] },
      cloud_identity: ACCOUNT,
      endpoint_url: ENDPOINT,
      schedule_minutes: 10080,
      enabled: true,
    });
    // 409: left over from an earlier run.
    expect([201, 409]).toContain(created.status());
    const list = await apiRequest(request, "admin", "GET", "/crypto/sources");
    const body = (await list.json()) as { data: { id: string; name: string }[] };
    const id = body.data.find((s) => s.name === SOURCE_NAME)?.id;
    expect(id).toBeTruthy();
    await apiRequest(request, "admin", "POST", `/crypto/sources/${id}/refresh`);
    await expect
      .poll(
        async () => {
          const r = await apiRequest(request, "admin", "GET", `/crypto/sources/${id}`);
          const s = ((await r.json()) as { data: { running?: boolean; asset_count?: number } }).data;
          return !s.running && (s.asset_count ?? 0) > 0;
        },
        { timeout: 60_000 },
      )
      .toBe(true);
  });

  test("walks from a source to the resource a key protects", async ({ page }) => {
    await loginAs(page, "admin");

    await page.goto("/crypto-sources");
    await expect(page).toHaveTitle(/Sources · Kryptkeeper/);
    await expect(page.getByText("Preview").first()).toBeVisible();
    await expect(page.getByRole("cell", { name: SOURCE_NAME })).toBeVisible();

    // The page reads the crypto assets route, never the removed 1.2 route.
    const apiPaths: string[] = [];
    page.on("request", (r) => apiPaths.push(new URL(r.url()).pathname));
    await page.goto("/inventory/keys");
    await expect(page).toHaveTitle(/Cloud Keys · Kryptkeeper/);
    const keyLink = page
      .getByRole("table", { name: "Stored cloud keys" })
      .getByRole("link")
      .first();
    await expect(keyLink).toBeVisible();
    expect(apiPaths).toContain("/api/v1/crypto/assets");
    expect(apiPaths.filter((p) => p.endsWith("/inventory/keys"))).toEqual([]);
    await keyLink.click();

    await expect(page.getByText(/What this key protects \(\d+\)/)).toBeVisible();
    const resource = page
      .locator("section, div")
      .filter({ hasText: /What this key protects/ })
      .getByRole("link", { name: /bucket/i })
      .first();
    await expect(resource).toBeVisible();
    await resource.click();

    await expect(page).toHaveURL(/\/data-encryption\?q=/);
    await expect(page).toHaveTitle(/Data Encryption · Kryptkeeper/);
    await expect(page.getByRole("table")).toContainText(/bucket/i);
  });
});

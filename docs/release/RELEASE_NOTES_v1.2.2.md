# Kryptkeeper 1.2.2

A patch release. It fixes the certificate list's status filter and the key usage that ECDSA-only
templates showed, and it ships a round of console fixes from a UI review. Upgrade if you run
1.2.1. Nothing in the database changes.

Thanks to [@adamdotenv](https://x.com/adamdotenv) for an outside review of kryptkeeper.io; the
website changes below came from it.

## Fixed

- **The Expired filter showed the whole inventory.** The certificate list's `status` filter knew
  only `active` and `revoked`, so the console's **Expired** filter, and the dashboard's Expired
  card that links to it, listed every certificate. It now selects expired and reissue-required
  certificates. An unknown `status` value is a 400 instead of being ignored, and the console no
  longer offers **Pending**, which matched nothing.
- **ECDSA-only templates listed RSA key usage.** A template whose allowed algorithms include no
  RSA key no longer lists `keyEncipherment` or `dataEncipherment`. Issuance already left them
  off every non-RSA certificate (RFC 5480, RFC 8410, the ML-DSA profile), so the template showed
  key usage it could never issue. New and edited templates are saved without them, and
  templates saved earlier read back the same way.
- **Phones:** choosing a certificate or a discovered endpoint scrolls to its details. The details
  panel sat below the whole list, so a tap changed nothing you could see.
- **1440px screens:** the certificate list fits without sideways scrolling. The issuer moved
  under the common name and the details column is narrower.
- **Sidebar:** only one item is highlighted at a time. Target Setup and Renewal Policy also lit
  up Targets.

## Changed

- **Approvals inbox shows the names.** A certificate approval row shows the common name and SANs
  from the pending CSR, so two requests from one template no longer look identical. The API adds
  `subject_cn` and `sans` (up to 20) to certificate items on `GET /api/v1/approvals/inbox`.
- **Sidebar order:** Certificates, Certificate Authorities and the rest of the estate come right
  after Today. Certificates had been the 20th link, below the fold on a 900px screen.
- **Tab titles:** each console page sets its own browser tab title ("Certificates · Kryptkeeper").
- **Phone filters:** the certificate filters other than search fold behind a Filters button.
- **Empty states** on Delivery Plugins, CT Findings and the privileged-credential list link to
  the catalogue, Settings or Target Setup they mention.

## Website

- A recorded tour of the seeded demo hub on the home page and /try/, link-preview images on
  every page, and Previous and Next buttons that follow a walkthrough's path.
- Muted and amber text meet WCAG AA contrast, the command blocks can be reached by keyboard, and
  the phone header keeps its links on one row.

## Upgrade notes

- No migrations, no new settings.
- API clients that sent a `status` value other than `active`, `revoked`, `expired` or
  `reissue_required` to the certificate list now get a 400 instead of an unfiltered list.

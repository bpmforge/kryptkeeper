# Kryptkeeper 1.7.1

A patch release that moves one date. Nothing in the database changes and nothing else behaves differently.

## Changed

- **The planned removal date of the old key inventory response is now 2027-03-05.** `GET /api/v1/inventory/keys`
  sends `Sunset: Fri, 05 Mar 2027 23:59:59 GMT` (1.7.0 sent 30 Jun 2027). The `Deprecation` date is still 2026-12-03,
  so the notice stays more than 90 days. The replacement is `GET /api/v1/crypto/assets?kind=key`.
- `kryptkeeper doctor upgrade` and [UPGRADING_2.0.md](../UPGRADING_2.0.md) carry the new date.

The route itself is unchanged and is removed only in 2.0, which has no release date yet.

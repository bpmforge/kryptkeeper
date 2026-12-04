# Kryptkeeper 1.7.2

A patch release that withdraws a date. Nothing in the database changes and nothing else behaves differently.

## Changed

- **The old key inventory response no longer has a removal date.** `GET /api/v1/inventory/keys` stops sending the
  `Sunset` header that 1.7.0 (30 Jun 2027) and 1.7.1 (5 Mar 2027) sent. It still sends `Deprecation` and a link to
  the replacement, `GET /api/v1/crypto/assets?kind=key`.
- The route is removed in 2.0, and 2.0 has no release date. [UPGRADING_2.0.md](../UPGRADING_2.0.md) says so.

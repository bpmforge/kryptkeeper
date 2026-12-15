# v2.0 upgrade test results

Scope: one forward upgrade of a real 1.7.2 SQLite install to the 2.0 build, with the rollback paths exercised on the same data directory. PostgreSQL, a multi-tenant hub, and an upgrade across several releases are **not** covered here (see "Not covered"). [UPGRADE_TEST_v0.9.md](UPGRADE_TEST_v0.9.md) remains the validated forward matrix for earlier releases.

Everything ran on one machine, against `127.0.0.1`, with a temporary data directory. The hubs ran in bootstrap auth mode with the database notification provider (`APP_NOTIFICATION_PROVIDER=db`), because the removal migration acts on the database table of rules.

## Method

1. Build the 1.7.2 hub from the `v1.7.2` tag and the 2.0 hub from the release branch (`go build ./cmd/kryptkeeper`, both with the same toolchain).
2. Start 1.7.2 on an empty data directory with a bootstrap root CA, then seed it:
   - A template and three certificates issued from the root CA through `POST /api/v1/certificates`.
   - An API key minted through `POST /api/v1/api-keys` (needs `APP_API_KEY_PEPPER` and `APP_API_KEY_AUTH_ENABLED=true`), used once on `GET /api/v1/inventory/keys` so the use counter has a row.
   - A plain-http-era agent: `POST /api/v1/agent/register` with an enrollment secret and no version header (an agent that never reported a build is treated as one that may still use `http`).
   - Two users and three notification rules (two that target the Opsgenie plugin, one webhook as a control) by SQL. **The rules API refused the Opsgenie rule** (`400 plugin "kryptkeeper.opsgenie" is not an enabled plugin`, because the plugin is not installed), so the two plugin rules, with targets `kryptkeeper.opsgenie/<credential>` and `kryptkeeper.opsgenie`, were inserted into `notification_rules`. The users have no create route in this auth mode, so they were inserted into `users`.
3. Stop 1.7.2, copy the data directory (the backup), run `kryptkeeper doctor upgrade` from the 2.0 binary against it, then start the 2.0 hub on the same directory.
4. Rollback checks: start 1.7.2 on the migrated directory; restore the backup and start 1.7.2 on it.

Seed before the upgrade: schema 406, 1 root CA, 1 template, 3 certificates, 2 users, 3 notification rules, 1 API key, 1 agent, 1 row in `key_inventory_route_calls`, 21 audit rows.

## Results

| # | Check | Result | Evidence (trimmed) |
|---|---|---|---|
| 1 | `doctor upgrade` from the **1.7.2** binary on the seed lists the three expected findings and exits 1 | PASS | `opsgenie_channels (2)`, `key_inventory_callers (1)`, `agents_plain_http (1)`; exit 1 |
| 2 | `doctor upgrade` from the **2.0** binary on the 1.7-shape data lists the same three, with the 2.0 wording, exits 1 and does not migrate | PASS | titles "(marked channel_removed in 2.0)" and "the removed route"; exit 1; schema still 406 afterwards |
| 3 | 2.0 hub starts on the 1.7 data directory; `/readyz` answers 200 | PASS | `readyz 200` |
| 4 | Migrations 000407 to 000410 applied, once, with one audit row | PASS | `schema.migrate.up` `{"applied":[407,408,409,410],"count":4}`, actor `system`/`kryptkeeper`; `schema_migrations` max 410 |
| 5 | Both Opsgenie rules kept and marked; the control rule untouched | PASS | SQL: `r-og1\|plugin\|kryptkeeper.opsgenie/cred1\|1\|1`, `r-og2\|plugin\|kryptkeeper.opsgenie\|0\|1` (enabled unchanged: 1 and 0), `r-wh\|webhook\|...\|1\|0` |
| 6 | Rules API shows `channel_removed: true` for the two, absent for the webhook, names and targets unchanged | PASS | `GET /api/v1/notifications/rules` |
| 7 | Exactly one warning about the removed channel at start | PASS | one line: `notification rules use a channel 2.0 removed; they are kept but cannot deliver` with `rules:2`, both names, `action` text. The hub's other start-up warnings (login disabled, short bootstrap token, `db` provider does not deliver) are test-configuration noise and are not about the removal |
| 8 | `GET /api/v1/inventory/keys` answers 410 with `Deprecation` and the successor `Link`; also for no credentials and for POST | PASS | `410 Gone`, `Deprecation: @1796256000`, `Link: </api/v1/crypto/assets?kind=key>; rel="successor-version"`, body `{"error":"gone",...}`; no `Sunset` header; no-credentials 410, POST 410 |
| 9 | The hub no longer counts calls to the removed route | PASS | counter row stayed at 2 across four 410 answers (the 2 were the two 1.7.2 calls) |
| 10 | `GET /api/v1/crypto/assets?kind=key` works | PASS | `200 {"data":{"assets":[],"next_cursor":""}}` (the seed holds no key assets) |
| 11 | `GET /api/v1/inventory/ssh-keys` works | PASS | `200 {"data":{"keys":[],"next_cursor":""}}`; the same route is a 404 on 1.7.2 |
| 12 | Certificates and users survived | PASS | 3 certificates (API total 3), 2 users (API total 2), root CA unchanged |
| 13 | `doctor upgrade` on 2.0 after the migration reports the expected lines | PASS | `opsgenie_channels (2)` still listed (marked rules are kept until moved); `key_inventory_callers (1)` (read from the kept counter table); `agents_plain_http (1)`; exit 1. `GET /api/v1/system/upgrade-readiness` returns the same findings |
| 14 | Downgrade by restore: 1.7.2 on the restored backup | PASS | `readyz 200`; schema 406; 3 certificates, 2 users, 3 rules; `GET /api/v1/inventory/keys` 200 again; rules API lists all three; `doctor upgrade` lists the Opsgenie rules |
| 15 | Downgrade without restoring: 1.7.2 on the migrated directory | PASS (refuses, as documented) | exits within seconds, no listener: `database schema version 000410 is newer than this binary's schema version 000406: refusing to start; run a newer kryptkeeper release, or restore a backup taken before the upgrade`. Nothing was changed: schema stayed 410 |

15 of 15 checks passed. No production code was changed.

## Observations worth knowing

- The 1.7.2 `doctor upgrade` command still opens and reads a 410-schema database (it lists the Opsgenie rules and exits 1) even though the 1.7.2 hub refuses to start on it. It writes nothing; the schema stayed 410. It is a read-only report, so this is not a defect, but a 1.7.2 binary on a migrated directory is not a sign the downgrade worked: only a hub that answers `/readyz` is.
- Seeding the Opsgenie rule needs SQL once the plugin is not installed, so this test covers the case "plugin removed or never installed before upgrade". The case "plugin installed, rule created through the API" is covered by `internal/bootstrap/notify_plugin_channel_test.go` and the migration test, not by this run.
- The 2.0 `doctor upgrade` exit status stays 1 after upgrading while any finding exists (marked rules, a recorded caller within 30 days, an old agent). That is the documented behaviour, not a failed upgrade.

## Commands (no host names or addresses beyond loopback)

```bash
git worktree add <scratch>/wt-172 v1.7.2 && (cd <scratch>/wt-172 && go build -o <scratch>/kk172 ./cmd/kryptkeeper)
go build -o <scratch>/kk20 ./cmd/kryptkeeper               # 2.0 tree

export APP_BOOTSTRAP_TOKEN=<token> AUTH_MODE=bootstrap APP_CERTIFICATE_PROVIDER=ca APP_DISCOVERY_PROVIDER=db \
  APP_NOTIFICATION_PROVIDER=db KRYPTKEEPER_TLS_DISABLE=true KRYPTKEEPER_DATA_DIR=<data> \
  APP_CREDENTIAL_STORE_PASSPHRASE=<hex> KRYPTKEEPER_KEYSTORE_PASSPHRASE=<hex> \
  KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true APP_API_KEY_PEPPER=<pepper> APP_API_KEY_AUTH_ENABLED=true \
  KRYPTKEEPER_AGENT_ENROLLMENT_SECRETS=<secret> APP_BIND_ADDR=127.0.0.1 PORT=<free port>
<scratch>/kk172 &                                          # seed through the API, plus the SQL noted above
cp -a <data> <data.bak>                                    # the backup, hub stopped
<scratch>/kk20 doctor upgrade; echo $?                     # readiness on 1.7-shape data
<scratch>/kk20 &                                           # the upgrade; same environment, same data directory
# downgrade proof: <scratch>/kk172 on a copy of the migrated directory (refuses), then on a restored <data.bak> (runs)
```

## Not covered

- PostgreSQL (the migrations 000407 to 000410 have PostgreSQL variants with their own migration tests; no live PostgreSQL upgrade was run for this page).
- A hub with several tenants, where `doctor upgrade` and the API scope their lists differently.
- An agent upgrade (the plain-http line was only seen in the report; no agent was moved to https), and the console banner and the Alerts page badge (API and CLI only).
- An Opsgenie rule created through the API with the plugin installed and then upgraded with the plugin still installed.
- `migrate down` across 000407 to 000410 (documented rollback is restore from backup; this run proved that path).
- A production-shaped data volume; the seed is small.

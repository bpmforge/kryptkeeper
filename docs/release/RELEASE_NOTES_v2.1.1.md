# Kryptkeeper 2.1.1

2.1.1 fixes the first impression: the five-minute demo now works for people outside the project, and the console is easier to find your way around. Nothing is removed or renamed, and no migration is added, so going back to 2.1.0 is a binary swap.

## What changed

- **The web console image is published.** Releases now publish and sign `ghcr.io/bpmforge/kryptkeeper-dashboard` and move its `latest`. The five-minute demo and the Helm chart's `dashboard.enabled` pull it, but no earlier release had published it, so a public pull was denied.
- **The demo fills the crypto estate.** `kryptkeeper demo seed` scans a small sample repository with the real scanner and uploads the result, and the try-it compose file adds OpenBao in dev mode as a read-only source, so Keys, Host encryption, Code and the dashboard's crypto strip show data. `demo reset` removes it.
- **Navigation.** Crypto estate sits under Certificates, groups fold, and the group holding the current page stays open. Machine Identities and SPIFFE moved to Access, Key Management to Certificates, and Cloud Keys is now called Keys.
- **First run** offers "See what I already have" next to the CA setup wizard, plus a skip.
- **Dashboard.** The risk gauge word follows the worst finding, so one critical certificate never reads "low". Live activity shows readable text instead of raw audit codes.
- **Documentation matches the product.** The README, deployment, air-gap, environment and screenshot-tour pages, and the preview register were checked against what the product does and corrected. The 2.1.0 release notes now list the ML-DSA changes that shipped in it.

## Not in 2.1.1

Certificate templates with AD CS parity (W48) and the other work on open pull requests are not part of this release.

## Before you upgrade

Back up as for any upgrade. 2.1.1 applies no new migration. See [UPGRADING_2.0.md](../UPGRADING_2.0.md).

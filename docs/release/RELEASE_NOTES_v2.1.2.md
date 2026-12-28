# Kryptkeeper 2.1.2

2.1.2 publishes the web console image that 2.1.1 meant to publish. Nothing else changes: no migration, no API change, so going back to 2.1.1 is a binary swap.

## What changed

- **`ghcr.io/bpmforge/kryptkeeper-dashboard` is published and signed**, with its `latest` tag. The five-minute demo and the Helm chart's `dashboard.enabled` pull it. 2.1.1's image build failed because the public OpenAPI spec showed the Git provider `forge` as `forge`, which no longer matched the console's code. The public spec names `forge` again.
- Everything in [2.1.1](RELEASE_NOTES_v2.1.1.md) applies: the demo fills the crypto estate, the navigation changes, and the documentation was corrected to match the product.

## Before you upgrade

Back up as for any upgrade. See [UPGRADING_2.0.md](../UPGRADING_2.0.md).

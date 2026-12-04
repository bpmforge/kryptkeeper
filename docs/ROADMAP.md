# Kryptkeeper roadmap

This page lists what Kryptkeeper does **not** do yet, and when we plan to do it.
Everything here was found during the 1.0, 1.1 and 1.2 builds, lab testing or security review
and was deliberately left out of a release, so it is written down rather than forgotten.

Each item has a target:

- **1.7**, **2.0**: planned for that release. Releases 1.3 to 1.6 have shipped, and no row targets them. Acting ships
  in 1.8 and step-down and rotation are planned for 1.9, both without breaking anything (D-378); 2.0 is where older
  behaviour is removed.
- **Later**: planned, but not scheduled for a numbered release. Some of these need a design decision first.
- **Needs an account**: the feature is built and tested against emulators or stand-ins. The
  real product or service is cheap or free to get (a trial, a free edition, a cloud or SaaS
  account), so the live run is waiting on us setting one up.
- **Needs partner or hardware**: the feature is built and tested against emulators or
  stand-ins, but finishing the proof needs a vendor, a customer or a purchase (an HSM, a
  hardware token, a sandbox contract, an appliance). We need that system in a lab.
- **Not planned**: we decided not to do it. The row says why.

The `Ref` column is our internal ticket or decision number, so you can ask about an item by
name. This page is updated in the same change that defers anything new
(see [ROADMAP_PROCESS.md](ROADMAP_PROCESS.md)).

Last updated: 2026-12-03.

## Windows and application installs

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Live re-run of the wrong just-in-time sudo password case | The hang was not reproduced on the 1.7 VM run; the fix (`sudo -v` check, class `sudo_auth_failed`) has unit tests only | Later | W45-15 |
| Scheduled scans: Windows 11 and Server 2022 with the shipped setup script, GitLab and GitHub Enterprise Server proof | The 1.7 runs covered Server 2025, the self-hosted forge and github.com only | Needs partner or hardware | W45-15 |
| Windows autoenrollment proof on Windows 10 and Server 2019, plus a lab runbook | Autoenrollment is proven on Windows 11, Server 2022 and Server 2025; Windows 10 and Server 2019 need ISOs the lab does not have (the owner-only); those versions and a step-by-step runbook are next. | Later | W26-13, W26-14 |
| Alerts page form for plugin notification channels | A notify plugin is chosen with channel `plugin` and target `<plugin_id>/<credential_id>` through the API; the Alerts page rule form does not offer it yet. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W38-02 |
| Ticket plugins: find op and approval sync | Plugin connections cannot adopt a ticket made just before a hub crash (no `ticket.find`), and cannot carry approval sync, which stays native (ServiceNow, Jira). Both need their own design before third-party code gets them. | Later | D-326 |
| Plugin SDK and runtime renamed from "delivery" to "plugin" | The SDK module (`sdk/delivery-go`) and runtime package (`internal/plugins/delivery`) now serve every plugin kind but keep their delivery names, so no plugin go.mod or import had to change (D-321). A rename is a mechanical follow-up with a compatibility module. | Later | D-321 |
| NSS certificate databases | Applications that keep certificates in an NSS database (for example some Firefox, Chrome-on-Linux and Red Hat directory server setups) are not discovered or updated today. | Later | lab coverage review, 2026-10-18 |
| Push renewals to nginx, Apache or Tomcat running on Windows through the Windows agent | The Windows agent discovers certificates (machine store, PEM and PFX files) but refuses install tasks; Windows installs go through agentless WinRM to IIS today. | Later | v1 lab, 2026-10-18 |
| Server 2025 member: clock-skew refusal and the `wstep.renew` predecessor label | Autoenrollment and chain validation are proven on a Server 2025 member (lab-ws25, 2026-10-26). The Kerberos clock-skew test was not run there, and the last two renewals audited as `wstep.enroll`: Windows sent no old-certificate signature. | Later | docs/release/LIVE_RESULTS_WINDOWS_KU_WS2025_v1.1.md |
| ECDSA machine templates through GPO autoenrollment | XCEP advertises RSA only, so an ECDSA-only template is withheld from Windows. ECDSA leaves are proven to be accepted by Windows (certreq, certutil, Schannel) when issued by CSR, not by autoenrollment. | Later | docs/release/LIVE_RESULTS_WINDOWS_KU_WS2025_v1.1.md |
| Offer ECDSA keys to Windows clients over XCEP | XCEP advertises RSA key sizes the issuance policy accepts; templates whose policy allows only ECDSA are not offered to Windows yet. | Later | v1 lab, 2026-10-18 |

## Discovery and inventory

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Show where a cloud certificate lives on its detail page, and retire ones removed at the source | Cloud certificates are inventory rows and each records its account, region and resource, but that is only in the database and the scan summary today. The certificate page does not show it, and a certificate whose cloud resource was deleted stays listed. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W38-05 |
| Real certificates for Key Vault and Certificate Manager keys that cannot be read, and for ACM certificates still pending | Without the certificate body only AWS ACM certificates with a known key become rows. Azure and GCP ones without a readable body are counted as skipped. | Later | W38-05 |
| Re-run the agent live harness against the inventory API | The W24-16 live agent checks now read GET /api/v1/agents/{id}/inventory instead of the hub database, but the edit has not been run against a real hub and agent yet. Retargeted 2026-12-03: The harness needs a live hub and agent that no 1.x wave has set aside time for. | Later | W38-05 |
| Inventory of SSH user keys | SSH host keys and SSH certificates are tracked; plain user keys are not yet collected. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W24-47 |
| Keep short-lived service-mesh certificates out of headline counts | Mesh certificates that live for hours inflate dashboard totals. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W24-51 |
| Quieter SSH discovery | Scanning an SSH port also logs a harmless TLS handshake error, which looks like a fault. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W24-52 |
| Keep custom ports when a scan is retried | A retried scan currently falls back to the default port list. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | V1 scan 2026-10-17 |
| Fetch missing intermediate certificates | When a server sends an incomplete chain, Kryptkeeper reports it but does not download the missing intermediate to complete the picture. | Later | post-0.9.3 planning |
| Merge the IP and hostname views of the same server | A server scanned by IP and by name shows up as two endpoints. | Later | post-0.9.3 planning |
| Agent reports unreadable files and listening ports the same way agentless scans do | Today the agent silently skips files it cannot read, so a gap in coverage looks like nothing is there. Includes the live agent test for this report. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W34-09 |
| Browser test for a target blocked by a root-owned install path | Proves end to end that the dashboard explains why such a target is blocked and clears once the credential is switched to helper mode. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W33-26 |
| Mark a scan job completed only after its certificates are in the inventory | A job reports `completed` a few seconds before its certificates appear in the estate, so anything that reads the estate right after must wait. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | DAY_ONE_RUN_v1.1 |

## Renewal, issuance and CA operations

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| More DNS-01 providers (Infoblox, PowerDNS) | Domain validation reuse drops to 10 days by 2029, so every renewal will need an automated DNS check wherever your zones live. DigitalOcean, GoDaddy, NS1 and Akamai Edge DNS now ship as DNS-01 plugins; the rest can be written the same way. | Later | W40, W38-08 |
| GoDaddy DNS-01 on the v3 API with personal access tokens | The GoDaddy plugin uses the v1 API with a classic developer key, which GoDaddy lists as deprecated for Domains through 2026. | Later | W38-08 |
| Sectigo, GlobalSign, Entrust and DigiCert issuers as signed first-party plugins | Vendor API changes could then ship without a Kryptkeeper release; they are built in for 1.1. | Later | D-320 |
| Commercial CA order workflows beyond issue and revoke (OV/EV validation, organisation and domain pre-validation) | Kryptkeeper waits while the CA validates; that work still happens in the CA's own portal. | Later | W36-00-DESIGN §1.8 |
| Venafi and Keyfactor inventory import | Lets you see what another certificate manager already tracks during a migration. | Later | W36-00-DESIGN §1.8 |
| Test an SSH key credential before saving it | Catches a wrong key or host before the first scheduled renewal fails. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W33-30 |
| Show which delivery path each certificate uses | Makes it obvious whether a certificate is installed by the agent, over SSH, by a plugin or by hand. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W20-25 |
| Revoke on Intune's request (wipe, retire) | Intune queues revocations for the certificates it asked for; the hub does not yet download them through the Intune revocation API and revoke, so a wiped device's certificate stays valid until it expires. | Later | W20-23, D-327 |
| Tenant scoping for migration batches | Under multi-tenancy, migration batches are not yet limited to the tenant that created them. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W24-53 |
| Name constraints on CAs the hub does not hold, and on directoryName SANs | The pre-signing check reads the issuing CA and the ancestors in the hub; a constraint only on an offline root that was never imported is still enforced by relying parties but not caught at issuance. directoryName SANs are not checked. | Later | D-332 |
| Readable DC in inventory subjects | The inventory shows a subject's DC components as a dotted OID with a hex value (the Go library's form); the template and ACME error messages already print DC=. | Later | D-332 |
| Bulk reissue from the certificate list | Bulk reissue cannot yet rebuild certificates that were issued from a client's own CSR; it needs a design decision on which certificates can be reissued without one. | Later | W33-33 |
| Automatic destruction of retired CA keys | After a CA key rotation the old key is retired but not yet destroyed after the grace period; destroying key material needs a final owner decision. | Later | V1 scans 2026-10-17 and 2026-10-18 |
| Restore from an audit archive | Audit archives can be written but not yet restored through the API or CLI. | Later | V1 scan 2026-10-17 |
| Credential source management in the UI, and CyberArk client-certificate authentication | Sources are created through the API (Target Setup can pick and test one but not create one), and the CyberArk plugin supports AppID plus allowed-machines authentication only, not a client certificate. | Later | W38-07 |
| Store rollout groups on the hub | Rollout groups are saved in the browser today, so they are not shared between operators or machines. | Later | UI review, 2026-10-18 |

## Post-quantum cryptography

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| PQC wave delivery to F5, Citrix and plugin targets | Waves install ML-DSA certificates on SSH nginx, Apache and HAProxy servers and on Kubernetes TLS Secrets, and roll back on a failed check. Proven live: HAProxy and a kind Secret (W40-01), and Apache httpd 2.4 on OpenSSL 3.5 with Apache and Kubernetes Secret rollback after a forced verify failure (docs/release/LIVE_RESULTS_PQC_APACHE_K8S_ROLLBACK_v1.1.md). Not yet live: Debian or RHEL httpd packages and real ingress controllers. F5 and Citrix targets and delivery plugins are still reported as "delivery unsupported": ML-DSA key import is not proven on those device APIs. | Needs partner or hardware | D-300, D-315, W31F-06, W40-01, P13 |
| Inventory-sources live harness uses the mTLS Entrust credential | W36-11 moved the Entrust source to client-certificate credentials; `tests/live/inventory-sources` still posts an API key to a plain-HTTP fixture, so the harness fails (docs/release/LIVE_RESULTS_v1.1.0_REGRESSION.md). Needs a TLS fixture with a client certificate. Retargeted 2026-12-03: Needs a TLS fixture with a client certificate that no wave has built. | Later | P17 |
| S/MIME certificates carry the mailbox as an email SAN | The engine ignores CSR email addresses, so `emailProtection` templates issue certificates with no rfc822Name SAN (pkilint, allowlisted as known-defect in scripts/lint/allowlist.json). Needs a name policy for who may claim which mailbox. | Later | T6 |
| Kubernetes Secret rollback without a window of the unverified certificate | After a failed verify the hub restores the Secret byte for byte, but the workload can serve the unverified successor until the kubelet syncs the volume again (seen live, docs/release/LIVE_RESULTS_PQC_APACHE_K8S_ROLLBACK_v1.1.md). Staging the successor in a second Secret, or verifying before the swap, would close it. | Later | P13 |
| PQC wave delivery to Tomcat | Tomcat is reported as "delivery unsupported" in a wave: our installer writes a PKCS#12 or JKS keystore, which we cannot build around an ML-DSA key, and it does not switch the connector to PEM files (which Tomcat supports). Needs a PEM install mode and a proof on Tomcat with JDK 24 or later. | Later | D-315, W40-01 |
| PQC wave delivery to Windows services (IIS, SQL Server, RDP, Exchange) | Reported as "delivery unsupported": these installers import a PFX file, we cannot build one around an ML-DSA key, and Microsoft documents ML-DSA certificate templates for AD CS (Windows Server 2025 with KB5087539 or later) but not Schannel serving ML-DSA certificates. Revisit once Microsoft documents it and a lab Windows host can prove it. | Needs partner or hardware | D-315, W40-01 |
| Prove the PQC posture page against more certificate types | The posture page matched the API on a live mixed estate, but certificates expiring after 2030, unrecognised key types and RSA-2048 were not in that estate. | Later | W31F-07 |
| MCP tool to propose a trust bundle | The hub API already lets the MCP agent propose a trust bundle (a human still approves); an MCP tool would let an assistant draft a CA rollover. | Later | W40-03 |
| Trust bundle targets by label and tenant | Agents carry neither today (D-203), so bundles target agent ids, a platform or all; labels would let you say "the web tier". | Later | W40-03 |
| Trust store push on SUSE and other distributions | Debian, Ubuntu and RHEL-family hosts are supported and proven live; SUSE uses a different anchor directory and refuses with a clear message today. | Later | W40-03 |
| Trust store push proven on Windows and macOS hosts | The Windows (certutil) and macOS (security) commands are covered by exact-command tests but have not run on real hosts. The Linux path is proven hub to agent in one run (debian:12, rockylinux:9; docs/release/LIVE_RESULTS_TRUST_STORE_E2E_v1.1.md). | Needs partner or hardware | W40-03 |
| IETF LAMPS composite signatures | Our hybrid certificates use their own documented encoding; we will move to the standard composite format once it is an RFC and mainstream verifiers accept it. | Later | D-172 |

## Crypto posture: keys, data encryption, source code and Bluetooth

Kryptkeeper manages certificates today. These rows are the plan to cover the rest of an
organisation's cryptography. Each area ships as a preview first and loses the label once it is
proven against real systems.

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Cloud key and data-encryption inventory proven on real Azure and Google Cloud accounts | Built and tested against fixtures that follow each cloud's API reference; the AWS half is also tested on AWS's emulator. A real run needs an account for each cloud. | Needs an account | W41-05, W41-06, W41-13 |
| Cloud key and data-encryption inventory proven on a real AWS account | Proven on AWS's emulator. Four emulator behaviours differ from real AWS (the account's default EBS key, a volume with no key id, rotation status on an asymmetric key, and the rotation date on an unfinished rotation) and are covered by fixtures only. | Needs an account | W41-13 |
| Access findings for Azure and Google Cloud keys | AWS keys are checked for a policy that lets any principal use them and for cross-account access. Azure and Google Cloud keys are not checked yet: that needs each cloud's role assignments or access policies. Retargeted 2026-12-03: Needs each cloud's role assignments or access policies read, which is new read access to design first. | Later | W41-07 |
| Edit the crypto policy in the console | The policy (standard profile, rotation limits, customer-managed keys required) is set through the API today. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W41-08 |
| Website walkthrough for connecting a cloud account and reading what a key protects | The guide story (U-66) is written; its screenshots need a capture run against a hub holding an account or the AWS emulator, after the live results are recorded. Retargeted 2026-12-03: The screenshots wait for a capture run against a hub holding an account or the AWS emulator. | Later | W41-12 |
| Connect every account of an AWS organization at once | Each AWS account is one source today. | Later | W41-03 |
| More services in the inventory | Redshift, OpenSearch, Kinesis, CloudWatch Logs and other services that hold data at rest. | Later | W41-04 |
| Scan C and C++ code that uses OpenSSL | 1.4 covers Go, Java, Python, JavaScript and TypeScript, and C#. C and C++ need their own rules for the OpenSSL EVP interface. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W42-04 |
| Scan Kotlin, Rust, Ruby, PHP and Swift code | Dependencies and committed keys are found in any repository; API-level rules cover the 1.4 languages only. | Later | W42-04 |
| Limit a code scan to files changed since a commit | `--changed-since REF` needs a pure-Go reader for Git pack files, which no 1.4 ticket builds. Full scans already fail only on new findings through the baseline. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | D-350 |
| Follow an algorithm through the code | The 1.4 scanner reads what a call site states. An algorithm chosen in another function, read from configuration or picked at run time is reported as unknown. | Later | W42-00 |
| Fewer code-scan findings in test capability probes | A weak cipher built only to ask whether the backend supports it (pyca-cryptography's `supported(only_if=...)` guards) is reported like a real use, and expected-exception contexts are recognised only on the parsed path, not the lexer fallback. 1.4 measured 99.6% (94.8% on the strict reading) on high and critical findings; see docs/release/LIVE_RESULTS_CODE_SCAN_v1.4.md. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W42-18 |
| Type-resolved Go analysis | Go is read without building the module, so a method called on a variable whose type comes from another package can be missed. Building it needs the module cache and can reach the network. | Later | D-344 |
| Apply the safe code fixes for you | The scanner suggests fixes in SARIF for TLS versions, verification flags and KDF iteration counts. Applying them to your working copy is up to you or your editor. | Later | D-348 |
| Import other scanners' findings | Gitleaks and other secret scanners already find cloud keys and API tokens. Importing their SARIF would show those findings next to Kryptkeeper's own. | Later | W42-00 |
| Code scanning template proven on GitLab | The GitHub and the self-hosted forge actions are proven on our own CI. The GitLab template follows GitLab's documentation; a live run needs a GitLab.com account. | Needs an account | W42-15 |
| Scan compiled binaries for cryptography | Binaries without source are out of scope for the source scanner. | Later | W42-00 |
| Read database encryption by logging in | 1.6 reads database encryption from the host: config files and the volume under the data directory. SQL Server TDE and per-table settings need a read-only database account, so they show as unknown. | Later | D-361 |
| The algorithm inside an encrypted PKCS#8 or OpenSSH key file | The agent reads only a key file's header lines, which do not name the algorithm for these two formats. Reading it means decoding the start of the file's body. | Later | D-360 |
| Host encryption from agentless scans | Agentless SSH scans store each volume, swap area and device stack, and agentless WinRM scans store BitLocker for a local administrator, as disk assets and `disk.*` findings under a host source per target. Shipped in 1.6.1; an agentless host has no per-host card on the Agents page. Operator guide `docs/ops/HOST_ENCRYPTION.md`. | 1.6.1 | W44-01, W44-04 |
| Key file headers and disk encryption details without the agent | Agentless scans report whether each volume is encrypted. The cipher, key derivation and unlock methods, and key file headers, need root or a new verb in the privilege helper, which changes its pinned hash for every install. | Later | D-363 |
| Self-encrypting drives on Linux | Drives that encrypt in hardware (Opal) are not detected on Linux yet; such a volume shows as unencrypted unless a software layer sits on it. | Later | D-363 |
| Check that recovery keys are escrowed | Whether a BitLocker recovery password is backed up to Active Directory or Entra ID, or a FileVault institutional key exists, needs a directory query or root. | Later | W44-00 |
| Age of Kubernetes Secret objects | 1.6 checks how Secrets are encrypted in etcd, not how old each Secret is. That needs a cluster connection that can list Secrets. | Later | D-367 |
| Vault PKI and database secrets engines in the crypto inventory | 1.6 reads KV version 2 metadata and transit keys. Other engines are listed by type only. | Later | D-366 |
| Key file findings with exceptions on agent hosts | 1.6 shows key file and keystore findings on the agent host report. Agent host files are not yet stored as discovered file rows, so these findings cannot take a per-file exception the way agentless findings can. | Later | W44-10 |
| Vault and OpenBao behind a private CA | The Vault source verifies the server against the system trust store. A source cannot name its own CA bundle yet. | Later | W44-11 |
| Host encryption proven on a managed Mac | The FileVault reader is tested against recorded output from Intel and Apple silicon Macs. A live run needs a Mac enrolled with the agent in the lab. | Later | W44-05 |
| Secret manager and managed Kubernetes encryption proven on real Azure, Google Cloud and AWS accounts | Key Vault secrets, Secret Manager, and EKS, AKS and GKE Secrets encryption are built against recorded responses that follow each cloud's API reference. | Needs an account | W44-12 |
| Scan connected repositories on a schedule from the hub | Connect a Git provider and have the hub scan repositories for you, as an alternative to running the scanner in your pipeline. Default branch only, with a read-only token; nothing is written to the repository. | 1.7 | D-335, D-370, W45-01..07 |
| Scheduled code scans proven on GitLab | The GitLab client follows GitLab's API documentation and is tested on recorded responses only; a live run needs a GitLab.com account. The 1.7 lab record says which of the GitHub and the self-hosted forge clients were run. | Needs an account | W45-01, W45-15 |
| Scheduled code scans proven on GitHub Enterprise Server and with a GitHub App token | The `/api/v3` base and the archive redirect of GitHub Enterprise Server, and an installation token minted by the user, are not run. Kryptkeeper does not mint or refresh app tokens. | Needs an account | W45-01, W45-15 |
| One scheduler across several hub replicas | The scheduled-scan scheduler has no lock: every replica with `code_scan.scheduled.enabled` on queues the same repositories, and each start-up fails every `running` job as `interrupted`, including another replica's. Run it on one replica until a lock exists (`docs/ops/SCHEDULED_CODE_SCANS.md`, section 9). | Later | W45-05, D-373 |
| Post code findings back to the repository | 1.7 reads repositories and never writes to them: no pull request comment, no check run and no upload to the provider's code scanning page from the hub. The pipeline scanner already produces SARIF for that. | Later | D-371 |
| Scan on push, and scan branches other than the default | Scheduled scans run daily or weekly on the default branch. Reacting to a push needs a webhook receiver, and other branches need a rule for which findings count. | Later | D-373 |
| Scheduled code scans for Bitbucket and Azure DevOps | 1.7 connects GitHub, GitLab and the self-hosted forge. | Later | W45-01 |
| Submodules and Git LFS content in scheduled scans | A scheduled scan reads one commit's archive, where a submodule is an empty folder and an LFS file is a pointer. Both are counted on the job, not followed. | Later | D-371 |
| SDKs for the crypto and code routes | The SDKs in `sdk/` (Go, Python, TypeScript) do not cover the crypto assets, code scan or code connection routes, so scripts that replace the old key inventory route call the API directly. | Later | W45-06 |
| Run scheduled scans on a separate worker | 1.7 runs each scheduled scan in a locked-down child process on the hub's host. A separate worker would keep source code off that host entirely. | Later | D-372 |
| See what 2.0 will change for your install | A report, a command and a console banner that list the removed features your install still uses, with what to do about each. | 1.7 | D-375, W45-13 |
| Remove the Opsgenie alert plugin | Atlassian is retiring Opsgenie. The plugin has warned since 1.1; move alerts to Jira Service Management, PagerDuty or a webhook. | 2.0 | D-329, D-375, D-387, W47-11 |
| Remove the old key inventory response | `GET /api/v1/inventory/keys` keeps its 1.2 shape through 1.x and answers with a deprecation notice from 1.7. Use the crypto assets API instead. | 2.0 | D-340, D-377, D-387, W47-12 |
| A written rule for when a preview label goes | A register of each preview area and the real-system run that removes its label. | 1.7 | D-376, W45-14 |
| Use a constrained Windows endpoint (JEA) for certificate installs | Kryptkeeper connects to Windows through the WinRM command shell. A JEA endpoint is reached through PowerShell remoting, which the client does not speak yet; 1.7 checks this in the lab and corrects the guidance. | Later | D-374 |
| Bluetooth pairing strength without the agent | 1.5 reads bond records through the agent. Reading them over SSH would need a new verb in the privilege helper, which changes its pinned hash for every install. | Later | D-352 |
| Bluetooth pairing strength on Windows and macOS | Both keep less about each bond than BlueZ does, and which pairing facts they expose has not been checked on real machines yet. | Later | D-352 |
| Measure the key size of a classic Bluetooth link | Classic bonds store no key size. Measuring it needs a live connection and a raw controller command. | Later | D-354 |
| Audit nearby Bluetooth devices | Advertising says nothing about pairing strength and collects personal devices. If added, it is off unless a tenant admin turns it on. | Later | D-336 |
| Bluetooth Mesh and Matter device certificates | Mesh certificate-based provisioning and Matter commissioning use X.509 device certificates, a natural fit for Kryptkeeper's CA side. | Later | W43-00 |
| Least-privilege plan proven on Windows | The 1.5 plan writes Windows guidance that is not yet proven in a lab. 2.0 applies only what the 1.7 lab matrix proved for a standard account; if it proved nothing usable, this moves to Later. No JEA endpoint or PowerShell remoting client. | 2.0 | D-356, D-386, W47-03, W47-09 |
| Secret age for accounts held in a PAM plugin | Vault and OpenBao report when a secret last changed; CyberArk and Delinea plugins do not report it yet, so the age shows as unknown. | Later | D-358 |
| Check a cloud account's attached permissions | The plan shows the read-only policy each cloud source needs. Comparing it with what the role really has needs extra read permissions on the cloud account. | Later | D-356 |
| Bluetooth pairing strength proven on a real host | The 1.5 parser, agent and findings are proven on fixture bond records only (docs/release/LIVE_RESULTS_BLUETOOTH_v1.5.md). The live run needs one classic and one Low Energy device paired to a managed Linux laptop. Retargeted 2026-12-03: the run needs a managed laptop and two Bluetooth devices; no wave is waiting on it. | Needs partner or hardware | W43-07 |
| Account access report proven on lab virtual machines | 1.5 is proven end to end in a container lab (docs/release/LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md): report, bootstrap retirement, plan applied by hand, renewal with the narrow account. Real virtual machines, other Linux distributions, systemd reloads and expiry by the clock are still to run. | 1.7 | W43-16, W45-15 |
| Kubernetes Role in the privilege plan for named Secrets | The plan can write a namespaced Role limited to the named Secrets, but the Secret names are inside the stored cluster credential, which the report never reads; Kubernetes hosts get guidance until discovery records them. | Later | W43-10 |
| Tell a cloud role from a long-lived access key | The report never reads a stored credential's content, so every stored cloud credential used by a cloud source is flagged as a possible long-lived key, even when it holds a role or a session token. | Later | W43-11 |
| Every tenant's plan in the scheduled evidence pack | The evidence pack you download carries your tenant's latest plan; the scheduled fleet-wide pack carries only the default tenant's plan when multi-tenancy is on. | Later | W43-15 |
| Step down to least-privilege accounts and rotate them | After a first scan with a privileged account, hand each Linux host's items to a narrow account, verify a renewal with it, switch, observe, then delete the stored privileged copy. Rotate stored SSH keys, Linux passwords and Vault or OpenBao AppRole secret ids on a schedule, and log in with short-lived SSH certificates where the host trusts the SSH CA. Each change is approved by a second person. Kryptkeeper stores only its own automation accounts, is not a general password vault, and never disables an account it did not create. | 2.0 | D-341, D-384, D-385, W47-02..10 |
| Move the console's Cloud keys page off the old key inventory route (2.0 blocker) | The Cloud keys page still reads `GET /api/v1/inventory/keys`, the route 2.0 removes. It needs a conversion to the shape of `GET /api/v1/crypto/assets?kind=key` before the route can go; 2.0 does not ship without it. | 2.0 | D-340, D-377, W47-01 |
| Re-encrypt existing objects, volumes and databases with a new key | 1.8 changes the default key for new writes and turns on key rotation. Rewriting data already stored cannot be undone, costs money and needs per-service batch tooling, so no release does it yet. | Later | D-383 |
| Destroy or schedule deletion of a key from Kryptkeeper | An irreversible action; Acting ships only actions that can be undone or compensated. | Later | D-383 |
| Rotate cloud access keys and application secrets | Kryptkeeper rotates only its own stored automation credentials. Other secrets are reported with the owner to ask. | Not planned | D-341, D-385 |
| Act on Kubernetes encryption settings, disks and databases | Changes to encryption configuration on hosts and clusters are class C or need per-product runbooks; Kryptkeeper reports them. | Later | D-380 |
| Cloud actions proven on a real account | The key rotation and default-encryption actions are Preview. AWS has run only against AWS's emulator, and Azure Key Vault and Google Cloud only against recorded responses that follow each provider's API reference. A run on a real AWS account, a real Azure subscription and a real Google Cloud project (including the permission strings marked unconfirmed in `docs/ops/actions/`) removes the label for that cloud. | Needs an account | D-380, W46-15 |
| Rotate a key now, as a forward-only action | `crypto.key.rotate_now` is not in 1.8: no provider call undoes a rotation (a new AWS key material, Azure version, Vault version or Google version stays), and every 1.8 action must be undoable. It could return as a type that is labelled forward-only, with no automatic undo and no undo proposal, a failed check ending in `needs_attention`, and 2-of-3 approval recommended. | Later | D-389, W46-01 |
| Vault and OpenBao transit actions | Vault and OpenBao have no action type in 1.8. Rotating a transit key has no undo; turning on automatic rotation (the transit key's config call) can be undone but needs a permission that also changes the key's minimum versions and deletion flag. | Later | D-389, W46-01 |
| Per-source rotation period for Azure Key Vault and Google Cloud KMS | AWS takes the period from the source's `rotation_period_days`. Azure and Google Cloud use a fixed 90 days, and the setting is stored but ignored for them. On Azure a key whose current version is older than 90 days is refused, because the vault might rotate it at once. | Later | W46-07 |
| Test write access reads the attached policy | `POST /api/v1/actions/test-write-access` compares an identity's policy with the published one, but no provider probe is connected in 1.8, so it always answers `cannot_tell`. First probe: AWS (identity policies plus the key policy, read and listed), then Azure role assignments and Google Cloud IAM bindings. | Later | W46-03, W46-01 |
| Settings route reports a partial failure | `PUT /api/v1/actions/settings` applies several source changes in order and stops at the first refusal. Earlier changes stay applied and are audited one by one, but the answer does not say which were applied. | Later | W46-10 |
| One proposal cap across several hubs | The limit of open proposals per source is checked inside one hub. Two hubs on one database can each pass it at the same moment; the unique active-run guard in the database still stops a second run on a resource. | Later | D-384, W46-04 |
| MCP tools for actions | The `mcp-agent` role can propose through the API and can never approve, but 1.8 adds no MCP tool to propose a fix or to read action runs. A read-only `list_actions` comes first; proposal tools follow. | Later | D-381, W46-12 |
| Finding and notification when a run needs attention | A run whose undo failed ends `needs_attention` and writes an audit row and a log line. It does not raise a finding or send a notification yet, and the evidence pack has no Actions section. | Later | W46-09, W46-11 |
| Find old unencrypted objects inside a bucket | The inventory reports a bucket's default encryption, not the state of each object written before the default changed. Needs an import of the provider's own inventory report. | Later | W41-00 |
| Classify how sensitive the data behind a key is | Kryptkeeper reports the key and the resource. It does not inspect the data, and it takes cloud tags only as hints. | Not planned | W41-00 |

## Notifications, ITSM and reports

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Opsgenie alerts plugin | The plugin is deprecated: Atlassian ends Opsgenie support on 2027-04-05, so we will not validate it against a real Opsgenie team. Use PagerDuty, Slack, Teams, email or a webhook. | Not planned | W38-02 |
| Schedule the remaining reports and use cron-style timing | A schedule can deliver nine reports on a daily, weekly or monthly cadence. PQC migration, renewal SLO, key custody, revocation activity, issuance velocity, change audit, compliance evidence, PQC countdown and anomalies still need a flat-table shape of their own, and exact days or times need a cron expression. | Later | W38-06 |

## Security and multi-tenancy

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Keep the dashboard sign-in refresh token in an httpOnly cookie | Removes the token from browser script storage as defence in depth. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | V1 scan 2026-10-17 |
| Tenant name in structured logs | Makes log searches per tenant possible in multi-tenant installs. | Later | V1 scans 2026-10-17 and 2026-10-18 |
| Pin container base images by digest | Today base images are pinned by tag; a digest makes builds fully repeatable. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | V1 scan 2026-10-17 |
| Tenant ownership for agents, workload identities and imported certificates | Under multi-tenancy these are global-admin-only, and certificates without a hub CA belong to the default tenant, until they carry their own tenant. | Later | D-203, S-06 |
| Use a workload's SPIFFE identity to call the hub | Workload identity scopes are enforced in tests but nothing yet signs in to the hub with an SVID. | Later | D-150 |
| Publish the plugin catalogue to the site automatically | The release workflow signs the catalogue and attaches it to the release, but copying it to kryptkeeper.io/plugins and deploying the site is still a manual step, and the workflow needs the plugin signing key added as repository secrets first. | Later | W37-11, D-328 |
| Catalogue upgrade prompts and plugin removal notices | The Catalogue tab marks an installed older version as upgradable, but it does not say when a catalogue plugin is withdrawn or revoked, and there is no keyless-signed catalogue option. | Later | D-328 |
| Client certificates for CyberArk CCP and other credential sources | CCP trusts the calling machine by AppID and allowed-machine list, so under multi-tenancy one tenant's admin can name another tenant's AppID. A per-source client certificate (or a per-tenant AppID allow-list) closes it. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | A-01, D-330 |
| Per-credential use grants | Connectors and targets check that a credential belongs to the caller's tenant, but within one tenant anyone who can manage discovery can bind any of its credentials to an endpoint they choose. A use grant per credential (or binding limited to the credential's creator role) closes that. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | C-02, D-330 |
| Allow-list for plugin `elevated_exec` | The gate is a deny-list of escalation and inline-shell forms; an allow-list of approved programs per plugin would make it a real boundary rather than a speed bump. | Later | A-04 |
| Credential-source and plugin-host reachability limits | Vault `base_url` and plugin credential URLs may name any private host and `/test` echoes the transport error; a per-tenant address allow-list and generic test errors stop it doubling as a port scanner. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | A-07 |
| Require signed plugins, and refuse rollbacks | A hub setting to refuse community (unsigned) plugins, a minimum version per plugin id, a freshness check on the catalogue, and redaction of fetched values in credentials-plugin errors. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | A-08, A-09 |
| Move PFX transfer off the WinRM command line | The encrypted PFX and its one-time password pass through PowerShell command lines and script text, which hosts with command-line or script-block logging record. A file-transfer channel (or WinRM file copy) with the password over stdin keeps them out of the logs. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | B-03 |
| Root-owned trust-push state directory | The trust helper now writes its state symlink-safely, but the directory is still owned by the agent user; moving it to a root-owned path removes the agent user's say over which roots get removed. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | B-04 |
| Windows install hardening | Import IIS and Exchange keys non-exportable, clean up machine-store keys when an early step fails, lock down the stage folder ACL, and report RollbackFailed for IIS and Exchange. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | B-06, B-07, B-08, B-11 |
| Template policy on Intune, SCEP and EST issuance | ACME applies its template's whole policy since 1.2.0 (D-332). These paths still check enroll roles only, not the template's key, SAN and validity policy, fixed subject RDNs or `require_approval`; Intune also fixes validity at 365 days. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | C-04, D-332 |
| Device attestation hardening | Per-tenant device identifiers, a required non-exportable TPM key (fixedTPM, sensitiveDataOrigin), and a hub-side record of consumed Intune transactions. | Later | C-05, C-06, C-12 |
| External CA create and verify edge cases | Fail the create when the tenant mapping cannot be stored, and compare the upstream subject with the CSR when the request sets none. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | C-08, C-09 |
| Scorecard hygiene on the public repository | Add a dependency-update tool and a SAST job, scope release-workflow write tokens, and stop shipping the historical 10-09 SBOM where OSV reads it as live dependencies (the public Scorecard is 4.6). Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | v1.1 scan 2026-10-27 |
| Independent penetration test | Our own scans found no critical or high issues; an outside test is the next level of assurance. | Later | W33-29 |

## Packaging and distribution

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Container images published by every release | 1.0.0 ships binaries, packages and the Windows MSI; 1.1.0 publishes a signed Helm chart at `oci://ghcr.io/bpmforge/charts/kryptkeeper`. Images still need their own publishing step on our release pipeline. Retargeted 2026-12-03: The release-candidate workflow builds the hub image; confirm that every release tag publishes it, then remove this row. | Later | D-210 |
| Homebrew tap | One command to install and update on macOS, instead of downloading the formula from the release. | Later | D-210, W25-10 |
| Signed apt and yum repositories | Lets Debian, Ubuntu, RHEL and Rocky hosts install and update with their normal package manager. | Later | D-210, W25-11 |
| Reproducible-build check and post-release signature verification | Proves anyone can rebuild the same binaries and that published signatures verify. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | W33-09 |
| macOS notarization | Without it, Gatekeeper may quarantine a downloaded agent binary until you allow it. | Later | macOS agent guide, W37 |
| Terraform provider in a public registry | Today the provider is installed from the release; a registry entry makes `terraform init` just work. | Later | S-04, W37 |
| Ansible collection published on Galaxy | The `kryptkeeper.pki` collection is built in 1.1.0; publishing it on Galaxy needs a Galaxy namespace. | Needs an account | W37 |
| Code and config comments cite docs/design/SECURITY_PRINCIPLES.md | About 25 Go, YAML and shell comments still name the private contributor rules file (`CLAUDE.md`) as the source of a rule; the public docs already point at the security principles page. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | public cleanup 2026-10-27 |
| Five-minute trial: one command brings up a hub with demo data | Evaluators should reach a working dashboard before they read a guide. | Later | W37 |
| Nightly fuzzing on a dedicated runner | The nightly fuzz workflow uses the same `ubuntu-latest` label as PR CI, so it lands on whichever shared Mac runner is free and competes with interactive dev work. It needs its own label and a dedicated (or cloud) runner. | Later | M5 runner 2026-10-27 |
| Stamp the version into images built with Docker Compose | Source builds report version `dev`, so a support question cannot tell which code a hub runs. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | DAY_ONE_RUN_v1.1 |

## Website and walkthroughs

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Windows-side walkthrough screens: the Group Policy enrollment policy, a domain client enrolling, the certificate in certlm.msc, and the ADCS dual-issue and cutover view | The Windows and Active Directory pages show the Kryptkeeper side today; the client side is proven in the lab but not yet shown step by step. | Later | SITE-01, SITE-02, SITE-03 |
| Linux host-side walkthrough screens: installing the agent and a certificate landing on disk with the service reloading | Same as above for Linux and macOS hosts. | Later | SITE-04, SITE-05 |
| Search across the website walkthroughs | With 68 walkthroughs, finding one by keyword is faster than browsing the feature pages. | Later | SITE-06 |
| Short video versions of the main paths | Some evaluators would rather watch a two-minute run-through than read steps. | Later | SITE-07 |
| Dark-theme screenshots on the website | Walkthrough screens are captured in the light theme only, so they stand out on the dark site. | Later | SITE-08 |
| Crop dialog-only walkthrough steps, or merge the "fill X" steps | Long walkthroughs repeat a full-page capture for every field; the key ceremony page is about 11,900px tall and unreadable on phones. | Later | SITE-10 |
| Walkthrough: use your existing CA (add an issuer, test it, create an external CA, issue over ACME) | The feature is documented in docs/ops/UPSTREAM_CAS.md; the screen-by-screen walkthrough on the website needs a capture run against a lab Vault. | Later | W36-17 |
| Capture the install-plugin result step showing trust tier and capabilities | The walkthrough stops at the install dialog, so the signed tiers and declared capabilities are described but not shown. | Later | SITE-11 |
| Recapture a dark 1.0 dashboard cover for "Getting around", and stronger covers for Windows and AD, Approvals and Build your own | The Getting around cover is from an older build, and the other three reuse screens that do not show the feature. | Later | SITE-12 |
| Hosted read-only copy of the five-minute demo | Every way to try Kryptkeeper needs a clone and Docker, so a phone reader or a cautious evaluator only gets the recorded tour on /try/. A hosted copy needs its own hub, a scheduled reset, read-only sign-in and abuse limits. | Later | SITE-13 |
| Re-record the demo tour and og:image on each release | site/media/demo-tour.mp4 and site/og.jpg come from a 1.2.2 hub seeded with `kryptkeeper demo seed`; they go stale when the dashboard changes. | Each release | SITE-14 |

## Console

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Dashboard risk gauge agrees with its own breakdown | The gauge can read "low" directly above a breakdown with critical and high findings and next to expired certificates, and Live activity shows raw event codes (`nhi.propose`) instead of readable text. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | UI review, 2026-11-30 |
| Smaller console polish from the 1.2 review | The user chip shows the role rather than the signed-in user, the Users table header stops short of the table width, the issue wizard draws a focus box around its step heading on load, the Migration source list says "Adcs", Settings has a stray sentence between cards and its report-schedule table clips recipients on phones, and the 404 page has no heading. Retargeted 2026-12-03: 1.7 is limited to the read-only work in the W45 design and the notice for 2.0 (D-369); this row was not scheduled into it. | Later | UI review, 2026-11-30 |


| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Screen-reader pass with VoiceOver and NVDA, and an updated accessibility conformance report | Automated WCAG checks pass; a manual screen-reader pass is what confirms the dashboard is usable without sight. | Later | W33-15 |

## Proven against real systems

These features work against emulators, mock devices or stand-in services in our lab. We
will mark each one proven once it has run against the real system. They are split by what
the proof needs, so you can see which ones are cheap to finish.

### Needs an account (cheap or free)

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| F5 BIG-IP and Citrix NetScaler certificate delivery | Proven against a mock appliance only. F5 offers a 30-day trial; NetScaler VPX Express is free. | Needs an account | W32-06, W19-11, W20-22 |
| SCEP enrollment from F5 BIG-IP | Not yet run against a real appliance (Palo Alto is in the next table). | Needs an account | W26-12 |
| Intune SCEP enrollment against a real Intune tenant | Proven against a stand-in for Entra, Graph and the Intune service that follows Microsoft's published client; the exact scope string, the notification field formats (thumbprint case, serial, hResult sign) and the Intune checks have not run against a real tenant. A trial tenant is enough. | Needs an account | W20-23, D-327 |
| AWS KMS, Azure Key Vault and Google Cloud KMS as CA key stores | Proven against emulators. AWS KMS signing (including digest signing and delete by ARN) and BYOK import of escrowed keys passed against AWS's own emulator as well as moto ([LIVE_RESULTS_AWS_EMULATOR_v1.2.md](release/LIVE_RESULTS_AWS_EMULATOR_v1.2.md)); real cloud permissions, key policies and HSM tiers are not yet proven, and ML-DSA signing in AWS KMS has not run anywhere (the emulator does not implement it yet). | Needs an account | W19-12, W23-20 |
| Disaster-recovery drill with CA keys in a cloud KMS | The drill passes with software and SoftHSM keys; the KMS half needs a cloud account. | Needs an account | W25-09 |
| Delivery to AWS, Azure and Google Cloud certificate services | Proven for HashiCorp Vault; the cloud legs need accounts. The AWS plugins cannot be pointed at an emulator yet (next row). | Needs an account | cloud delivery live results |
| AWS Private CA issuance and revocation | Passed against AWS's own emulator (requested validity and SHA256WITHECDSA checked on the leaf; revocation confirmed in the emulator's audit report and CRL) and against moto, whose revoke is a no-op ([LIVE_RESULTS_AWS_EMULATOR_v1.2.md](release/LIVE_RESULTS_AWS_EMULATOR_v1.2.md)). A run against a real Private CA needs an AWS account. | Needs an account | W36-16 |
| ServiceNow, Jira Cloud, Zendesk and Freshservice connectors | Proven against stand-in services. A run against real instances (Zendesk and Freshservice soft-delete behaviour, API-token auth, rate limits) needs those accounts. | Needs an account | W32-18, W38-09 |
| Slack, PagerDuty and Microsoft Teams alerts | Proven against local receivers. PagerDuty is also built as a notify plugin, and Teams only as one (Workflows webhook); a run against a real Slack workspace, Teams flow and PagerDuty service needs those tenants. (Opsgenie is deprecated; see the Notifications section.) | Needs an account | W30-19, W38-02 |
| DNS-01 challenges in Route 53, Azure DNS and Google Cloud DNS | Proven with local DNS and with Cloudflare against Let's Encrypt staging. | Needs an account | ACME DNS providers live results |
| DNS-01 through the DigitalOcean, GoDaddy, NS1 and Akamai Edge DNS plugins | Proven against local stand-ins shaped like each vendor's API (Akamai's EdgeGrid signature is checked against the vendor's test vectors); a run against a real account at each vendor, and against a public CA, needs those accounts. | Needs an account | W38-08 |
| A custom AWS endpoint for the AWS delivery plugins and the Route 53 DNS-01 connector | The AWS (ACM, ALB, CloudFront) and Secrets Manager plugins and the Route 53 connector only call the public `*.amazonaws.com` hosts, so they cannot use a VPC endpoint or be tested against AWS's emulator the way KMS, ACM inventory and Private CA now are. Needs an endpoint field (plus the manifest network grant) in each; see the results page for the exact files. | Later | [LIVE_RESULTS_AWS_EMULATOR_v1.2.md](release/LIVE_RESULTS_AWS_EMULATOR_v1.2.md) |
| Terraform deployment into a real AWS account | The Terraform module validates; apply and destroy in a sandbox account are not yet run. | Needs an account | W25-16 |

### Needs partner or hardware

| Item | Why it matters | Target | Ref |
|---|---|---|---|
| Disaster-recovery drill with CA keys in a vendor HSM | The drill passes with software and SoftHSM keys; a vendor HSM is not in our lab. | Needs partner or hardware | W25-09 |
| YubiKey attestation for code-signing requests | The refusal path is proven; the success path needs a real YubiKey (a small purchase). | Needs partner or hardware | code-signing live results |
| ACME device attestation on real devices | Proven with generated Apple-style and TPM attestation chains only; a real run needs an Apple MDM-managed device (Managed Device Attestation) and a TPM host with an AIK certificate issued by your attestation CA. | Needs partner or hardware | W40-02 |
| SCEP enrollment from a Palo Alto appliance | Not yet run against a real appliance; it needs a Palo Alto VM-Series licence or a customer lab. | Needs partner or hardware | W26-12 |
| DigiCert inventory sync and upstream renewal | Proven with fixtures; the DigiCert sandbox run needs a sandbox contract. | Needs partner or hardware | inventory and upstream-renew live results |
| Target credentials from CyberArk and Delinea | HashiCorp Vault and OpenBao are proven live; the CyberArk Central Credential Provider and Delinea Secret Server plugins pass the credentials conformance suite and an in-hub test against mocks only. A run needs a CCP with an AppID and a Secret Server with an application account. | Needs partner or hardware | W38-07 |
| Service fingerprinting on Active Directory, F5 BIG-IP, Citrix ADC and other appliances | The fingerprint tells for these are tested against recorded fixtures only; real AD domain controllers, 389 Directory Server, F5, Citrix, Fortinet, Palo Alto, VMware, iDRAC/iLO and Exchange are needed to prove them. | Needs partner or hardware | fingerprint recall v0.22 |
| Issuance and revocation through Sectigo, GlobalSign, Entrust, DigiCert and Google CAS | Built and tested against recorded API responses (AWS Private CA is in the "Needs an account" table); a run against each real service needs a commercial account or contract. Vault PKI and EJBCA are proven against real containers. | Needs partner or hardware | W36-07..W36-11, W36-16 |
| Reference deployments | Named or anonymised customer deployments come from real customers, not from us. | Later | W33-28 |

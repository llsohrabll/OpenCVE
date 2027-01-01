# Patch Management · vendor advisories and installation checks

Use **Patch Management → Vendor advisories** (`/patches/`) to find a publisher's fix for a specific release. Use **Installations** (`/patches/?tab=installations`) to see which assets in your projects match that release and what evidence supports each decision.

Nightwatch reads advisory metadata and evaluates signed observations. It never installs an update, restarts an endpoint or opens a remote session. Approval, rollout and rollback stay with your patching team.

## Find a fix

1. Search for a CVE, KB, product or version. Keep **All sources** selected if the affected software runs on different operating systems.
2. Check the publisher and release on each row. Expand **Inventory mapping** and copy the exact identifiers. Open the advisory or KB to check prerequisites, architecture, known issues and restart instructions. If present, **Microsoft Update Catalog** opens a search for that KB.
3. Switch to **Installations**, choose the project and search by asset ID or product. The source filter limits advisory matches. An empty match list is inconclusive.
4. After the approved change, [collect fresh evidence](#collect-fresh-evidence) on the affected system. Review the reason under each result. A successful import alone does not establish that a fix is running.

For example, search for `CVE-2024-6387` on an instance with the relevant feeds. Debian lists `1:9.2p1-2+deb12u3` as the fixed OpenSSH source version for Bookworm. Red Hat publishes its own packages for applicable Enterprise Linux releases. Compare each installation against its distribution's row. [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2024-6387) · [Red Hat RHSA-2024:4312](https://access.redhat.com/errata/RHSA-2024:4312)

Public CVE pages show up to 20 publisher rows in **Official fixes & remediation**. The private library has 30 rows per page. **Installations** shows eight assets per page and checks a bounded set of candidates, displaying at most 100 matches per asset. Consult the publisher for complete coverage. Only the private view includes asset or project information.

Enabled feeds also supply the [official fixes section in AI emails](../notifications.md#official-fixes-in-ai-emails). Intelligent automation rules can also [follow up when a fix is confirmed](../notifications.md#follow-up-when-a-fix-is-confirmed-later) after an alert. Disabling a feed removes its rows from later messages.

## Start the feeds

Run the server commands in a Bash shell in the deployment directory. First follow the [installation and upgrade instructions](../../README.md), preserve the existing Compose project and volumes, and back up the database. Confirm the new image and schema are active.

```bash
docker compose exec -T webserver python manage.py check
docker compose exec -T webserver python manage.py showmigrations dashboards
```

Look for `[X] 0013_official_patches`. The real feeds are separate from the [synthetic baseline](baseline.md). They need outbound HTTPS access. No vendor token is required.

### Option A · one-time import or operator-managed schedule

The following example imports Red Hat's CVE record and selected Debian source packages. It also enrolls those feed keys for later refreshes.

```bash
docker compose exec -T webserver python manage.py sync_advisories \
  --feed redhat:CVE-2024-6387 \
  --feed debian:openssh,openssl,curl,nginx,apache2,php8.2,sudo,git,glibc
```

For Microsoft, first import CVEs into your local catalog. Pick a published month with matching local CVEs. The following example requests July 2024. An empty intersection can cause the document to be held.

```bash
docker compose exec -T webserver python manage.py sync_advisories --feed msrc:2024-Jul
```

| Publisher | Feed key | Coverage |
| --- | --- | --- |
| [Microsoft Security Response Center](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) | `msrc:YYYY-Mon` | English month abbreviation. Monthly CVRF records for local CVEs, retaining previously imported IDs in scope. KBs, fixed builds and restart guidance depend on the product row. |
| [Debian Security Tracker](https://security-tracker.debian.org/tracker/) | `debian:openssh,openssl` | One to 20 source packages. The worker downloads the full index and filters locally. Avoid overlapping lists, as each distinct key is tracked separately. |
| [Red Hat Security Data](https://access.redhat.com/security/data) | `redhat:CVE-2024-6387` | One public CVE per key, limited to supported RHEL release and package statements. Layered products, modules and containers need separate review. |
| [Cisco PSIRT](https://www.cisco.com/.well-known/csaf/index.txt) | `cisco:2026/cisco-sa-sdwan-webauth-xr8beuuu` | Use the year and lowercase filename from Cisco's CSAF index without the `.json` suffix. Only supported two-column first-fixed release tables establish a fix. |
| [Fortinet](https://www.cve.org/CVERecord?id=CVE-2024-21762) | `fortinet:CVE-2024-21762` | Requires a FortiGuard reference and an explicit upgrade for the same product and release line. |
| [Palo Alto Networks](https://security.paloaltonetworks.com/CVE-2024-3400) | `paloalto:CVE-2024-3400` | Selected PAN-OS fixes with matching status transitions and upgrade instructions. Check maintenance-specific hotfixes separately. |
| [VMware by Broadcom](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390) | `vmware:CVE-2025-22224` | Supported CVE and product combinations in reviewed Broadcom response matrices. A release range alone cannot establish a fix. |
| [Juniper Networks](https://supportportal.juniper.net/JSA103163) | `juniper:CVE-2025-60006` | A single supported product, one Juniper security advisory and explicit release corrections. Service releases and Evolved builds are distinct. |

#### Import the five network and virtualization examples

```bash
docker compose exec -T webserver python manage.py sync_advisories \
  --feed cisco:2026/cisco-sa-sdwan-webauth-xr8beuuu \
  --feed fortinet:CVE-2024-21762 \
  --feed paloalto:CVE-2024-3400 \
  --feed vmware:CVE-2025-22224 \
  --feed juniper:CVE-2025-60006
```

Cisco publishes the [CSAF document](https://www.cisco.com/.well-known/csaf/2026/cisco-sa-sdwan-webauth-xr8beuuu.json) directly. The other four integrations read vendor-authored records from the [CVE Services API](https://cveawg.mitre.org/api/cve/CVE-2024-21762). Both the assigning organization and the record author must match the expected vendor. A third-party report about the same product can therefore remain outside the feed.

If the [FortiGuard bulletin](https://fortiguard.fortinet.com/psirt/FG-IR-24-015) returns HTTP 500 on your network, choose **Vendor CVE record** beside the advisory or open the [Fortinet-authored CVE record](https://www.cve.org/CVERecord?id=CVE-2024-21762) to review affected versions and solutions. The bulletin and data feed use different hosts. Recheck the bulletin for upgrade prerequisites before scheduling the change.

Run `sync_advisories` without arguments to refresh due, enabled keys. Add `--discover` for one discovery pass. Use `--force --feed KEY` to retry a specific key before its normal interval after resolving a problem. Disable a key with `--disable KEY`. To enable it again, request it explicitly with `--feed KEY`. Disabling hides its records without deleting prior revisions.

### Option B · hourly discovery worker

The packaged worker is optional. Add `COMPOSE_PROFILES=advisories` to your protected deployment `.env`. If profiles are already enabled, append `advisories` to the comma-separated list. Once the main installation is running, start and inspect the worker.

```bash
docker compose --profile advisories up -d --no-deps advisory-worker
docker compose --profile advisories ps advisory-worker
docker compose --profile advisories logs --tail 60 advisory-worker
```

The worker runs `sync_advisories --watch --discover` and sleeps about an hour between passes. Each pass considers the default Debian package list, the latest eligible MSRC month, selected Red Hat advisories and a batch of enabled keys.

For network and virtualization coverage, discovery starts with [`network.STARTERS`](../../web/dashboards/remediation/network.py), a small list of document IDs. The worker retrieves the corresponding publisher data. It also reads up to three eligible advisory paths in Cisco's public index order and considers up to three recently updated public CVEs per vendor from the local catalog for Fortinet, Palo Alto Networks, VMware and Juniper Networks. Use `--feed` for specific missing records. Automatic discovery does not cover every historical advisory or release.

- Allow direct HTTPS to `api.msrc.microsoft.com`, `security-tracker.debian.org`, `access.redhat.com`, `www.cisco.com` and `cveawg.mitre.org`. The downloader verifies TLS, rejects redirects and ignores proxy environment variables. Outbound requests can include public CVE or advisory IDs. Discovery reads no private inventory, observations, user searches or project subscriptions. It never polls your devices.
- Normally a key is due after 12 hours. A failed refresh retains its last accepted revision and blocks verification for that feed. A successful check must be less than 36 hours old. Monitor the **Advisory sources** cards as well as container health. A heartbeat only confirms worker activity.
- For **Sync failed**, inspect the worker log for the affected key. Check outbound access, response format, local CVE coverage and space for database growth. A malformed document, an unsupported or empty result, or a steep drop in coverage can prevent publication. Resolve the cause and retry that key.
- To pause discovery, run `docker compose --profile advisories stop advisory-worker` and remove only `advisories` from the enabled profiles before the next deployment.

## Map inventory to the exact release

An organization administrator can preview and confirm a CSV in **Asset inventory** (`/inventory/`). Use one stable asset ID per machine and product pair. The rows below illustrate the format. Replace the IDs, releases and installed versions with measured values. Avoid importing example assets into a working project.

```csv
asset_id,vendor,product,version,environment,exposure,owner,platform,package,build,importance
PC01,microsoft,Windows 11 Version 24H2 for x64-based Systems,24H2,lab,internal,Desktop,msrc:12390,,10.0.26100.1000,normal
SSH01,debian,openssh,1:9.2p1-2+deb12u2,lab,internal,Unix,bookworm,debian:openssh,,high
SSH02,redhat,openssh,0:8.7p1-38.el9_4.1,lab,internal,Unix,cpe:/o:redhat:enterprise_linux:9,redhat:openssh,,high
```

- **Windows** — Prefer the full Microsoft product label and exact MSRC product ID. Set `build` to the four-part OS build. Check the edition, CPU architecture and servicing branch. A larger KB number or build alone cannot prove KB coverage.
- **Debian** — Enter the source package name, distribution codename and source version, including any epoch and distribution revision. For example, the `openssh-server` binary belongs to the `openssh` source package.
- **Red Hat** — Copy the exact release CPE and source package identity. Supply the RPM epoch, version and release. A package from another major release is unsuitable evidence.
- **Other products** — Use the CVE references and publisher guidance. Missing adapters, unmatched platforms and unrecognized versions cannot establish remediation.

### Network appliances and virtualization

Use the same CSV header for these five example assets. Keep `package` and `build` empty. Copy the release label from **Inventory mapping** into `platform` exactly, including spaces, parentheses and letter case. Place the measured full release or build string in `version`. The importer normalizes product capitalization and spaces. A partial product name cannot establish identity.

```csv
asset_id,vendor,product,version,environment,exposure,owner,platform,package,build,importance
WAN01,cisco,Cisco Catalyst SD-WAN Manager,20.12.8.1,lab,internal,Network,20.12,,,high
FW01,fortinet,FortiOS,7.4.2,lab,internal,Network,7.4,,,high
FW02,paloalto,PAN-OS,11.1.2-h3,lab,internal,Network,11.1,,,high
HV01,vmware,ESXi,ESXi80U3d-24585383,lab,internal,Virtualization,8.0 U3,,,high
EDGE01,juniper,Junos OS Evolved,24.2R2-S2-EVO,lab,internal,Network,24.2,,,high
```

The following checkpoints apply to the named CVE only. The examples illustrate published remedies for these advisories. Check the current vendor guidance, hardware compatibility, feature prerequisites and other open CVEs before selecting a production upgrade.

| Example | Publisher record and named fix | How to review the match |
| --- | --- | --- |
| WAN01 | [Cisco CVE-2026-76504](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-webauth-xr8beuuU) · `20.12.8.2` | Cisco explicitly lists `20.12.8.1` as affected. Expect **Update needed**. A gap in the affected list gives no assurance. Some IOS and IOS XE bulletins require Cisco Software Checker. |
| FW01 | [Fortinet CVE-2024-21762](https://www.cve.org/CVERecord?id=CVE-2024-21762) · `7.4.3` | FortiOS `7.4.2` falls inside the published `7.4.0` through `7.4.2` interval. Expect **Update needed**. Do not apply FortiProxy guidance to FortiOS. |
| FW02 | [Palo Alto Networks CVE-2024-3400](https://security.paloaltonetworks.com/CVE-2024-3400) · `11.1.2-h3` | Check the maintenance build and hotfix suffix together. A fix for another maintenance build may follow a different path. |
| HV01 | [Broadcom CVE-2025-22224](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390) · `ESXi80U3d-24585383` | Check the update train and complete build. `8.0 U2` has a separate remedy. Eligible builds require a reviewed matrix entry. NSX `4.2.1.x` also has its own line. |
| EDGE01 | [Juniper CVE-2025-60006](https://supportportal.juniper.net/JSA103163) · `24.2R2-S2-EVO` | Keep the full service release and `-EVO` suffix. Junos OS Evolved and Junos OS are separate products. |

For FW02, HV01 and EDGE01, the example inventory versions already equal the named fix. Expect **Needs review** until a trusted collector provides fresh, signed evidence of both installation and activation. A different release, even one with a larger number, can require manual review. Exact matches apply only to the selected branch and remedy. Resolve hardware and configuration conditions with the vendor before closing a finding.

## Collect fresh evidence

A trusted operator signs an observation from a specific installation. The signature binds the report to a project, asset and inventory revision. It authenticates the signer and the signed values. The accuracy of those values depends on the collector host, the operator's asset mapping and the collection method. Treat these files as sensitive and transfer them through your approved secure channel.

### 1. Create a key on a trusted signing workstation

Use an isolated Python environment with the `cryptography` package from your approved dependency source. The [web dependency lock](../../web/requirements.lock) lists the project's version. The commands below assume Bash and a copy of the repository tools.

```bash
umask 077
mkdir -p "$HOME/nightwatch-evidence"
cd "$HOME/nightwatch-evidence"
python3 /path/to/tools/sign_patch_observation.py create collector.pem collector.pub
```

Choose a strong passphrase of at least 12 characters. Use a distinct key per project. Keep the encrypted private key and passphrase on the trusted signer. Transfer **only** `collector.pub` to a protected directory on the application host. Never commit keys, exported templates or signed observations.

### 2. Enroll the public key and export an asset template on the application host

An authorized server operator can find the organization and project UUIDs by their exact names. Replace the sample names with your own.

```bash
docker compose exec -T webserver python manage.py shell -c \
  'from projects.models import Project
p = Project.objects.get(organization__name="ExampleOrg", name="ExampleProject", active=True)
print(p.organization_id, p.pk)'
```

Set `ORG` and `PROJECT` to the two UUIDs in that order. Use the same protected directory for files on each host or change the paths as needed.

```bash
umask 077
DIR="$HOME/nightwatch-evidence"
ORG="replace-with-organization-uuid"
PROJECT="replace-with-project-uuid"
docker compose exec -T webserver python manage.py import_patch_observations enroll \
  --organization "$ORG" --project "$PROJECT" < "$DIR/collector.pub"
```

Record the returned 64-character key ID. Select one active asset by its exact inventory ID. Use sequence 1 for the first observation, then increase the sequence with each new observation for that key and asset.

```bash
KEY_ID="replace-with-returned-key-id"
ASSET="SSH01"
docker compose exec -T webserver python manage.py import_patch_observations template \
  --key-id "$KEY_ID" --asset "$ASSET" --sequence 1 > "$DIR/asset.json"
```

Transfer the fresh template to the corresponding endpoint. Confirm the organization, project, asset and product mapping before collection. For the Windows example below, export the template for `PC01` instead.

### 3. Measure one endpoint

**Debian 12 or later** — Use system Python 3.11 or newer, `python3-apt`, current trusted Debian package lists and permission to inspect the selected local process. Choose the actual service's main PID. Here the example assumes an active OpenSSH daemon managed by `ssh.service`.

```bash
umask 077
cd "$HOME/nightwatch-evidence"
/usr/bin/python3 -I /path/to/tools/collect_debian_patch.py \
  --template asset.json --package openssh-server \
  --pid "$(systemctl show --property MainPID --value ssh.service)" > observation.json
```

This read-only helper checks one native executable against local package and process information. It requires the installed version in a trusted local Debian index. It cannot certify other processes, libraries or scripts. A replaced executable or incomplete evidence can leave `active` empty. Investigate before signing. [Debian helper](../../tools/collect_debian_patch.py)

**Windows** — Use native PowerShell 5.1 or later on the matching computer. Review the exact release and product ID before confirming. Save the template on a local fixed drive. For a generic family name with an MSRC ID, also pass `-MsrcProductName` with the full official label.

```powershell
$report = & .\tools\collect_windows_patch.ps1 `
    -TemplatePath 'C:\Evidence\asset.json' `
    -ExpectedComputerName 'PC01' -ConfirmAssetMapping
if ($report) {
    [IO.File]::WriteAllText('C:\Evidence\observation.json', $report, [Text.UTF8Encoding]::new($false))
}
```

The [Windows helper](../../tools/collect_windows_patch.ps1) supports selected Windows 10, Windows 11 and Server 2016, 2019, 2022 and 2025 releases. It compares boot and installed builds and checks pending restart signals. Missing boot evidence or a pending restart can leave `active` empty. The hotfix provider only reports a subset of updates. A missing KB requires review. This workflow cannot certify hotpatch activation. [Microsoft hotfix provider documentation](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-quickfixengineering)

**Red Hat, network appliances and virtualization** — Supply your own approved collector for RHEL, Cisco, Fortinet, Palo Alto Networks, VMware and Juniper. Measure the installed image and the running release separately for each asset. For a cluster or high-availability pair, collect each member's state independently. Nightwatch does not log into devices or obtain evidence from a management console automatically.

**Existing inventory agent** — An approved collector can read the template, verify its mapping against the endpoint, remove the informational `mapping` field and fill only the following fields. Preserve all remaining JSON field names, types and values. Never infer the running version from an inventory entry.

| Field | Evidence required |
| --- | --- |
| `installed` | Measured source package version, four-part Windows build or exact appliance or hypervisor release identifier. |
| `active` | Independently observed running version, or an empty string when unavailable. |
| `collected` | Collection timestamp in ISO 8601 with timezone, after key enrollment and the latest inventory update. Keep clocks synchronized. |
| `kbs` | List of installed Windows KB identifiers such as `KB1234567`. Use `[]` for non-Windows observations. |

### 4. Review, sign and import

Review the unsigned result on the trusted signing workstation. Verify its endpoint provenance and identifiers against the issued template. Never sign a file just because the JSON parses.

```bash
umask 077
cd "$HOME/nightwatch-evidence"
python3 /path/to/tools/sign_patch_observation.py sign collector.pem observation.json > signed.json
```

Transfer `signed.json` to the application host. From the deployment directory run the following command.

```bash
docker compose exec -T webserver python manage.py import_patch_observations import \
  < "$HOME/nightwatch-evidence/signed.json"
```

Expect **Observation accepted** or **Already imported** for a replay of the latest eligible observation. A rejected observation needs investigation. Check the signature, time, size, sequence and project. The server accepts at most 64 KiB per import. After an inventory change, export a new template and collect again. Both sequence and collection time must advance for a new report from the same key and asset.

### 5. Review the installation decision

Reopen **Patch Management → Installations**. Read the reason on the matching CVE row. A verified row applies only to the reported installation and the corresponding remedy.

| Result | Next step |
| --- | --- |
| **Update needed** | The reported version meets a supported affected-version rule. Check prerequisites and plan the approved change. |
| **Activation pending** | The fix is installed while the measured running version is still affected. Follow the vendor's activation procedure and collect again. |
| **Needs review** | Check product scope, servicing branch, KB evidence, unsupported comparisons or missing runtime proof. Do not copy the installed version into the active field. |
| **Evidence stale** | Refresh the publisher source or collect a fresh observation, according to the displayed reason. |
| **No published fix** | Review the publisher's mitigation guidance and monitor the release. |
| **Vendor exclusion** | Confirm the excluded package and release match this asset exactly. |
| **Fix verified** | Fresh signed evidence supports the installed and running versions for this remedy. Keep monitoring for revisions. |

Observations expire after 24 hours for critical or internet-facing assets and seven days for other assets. Unsupported or stale evidence cannot produce a new verified result. An inventory revision invalidates earlier evidence. For lost, retired or compromised keys, revoke the key on the server and enroll a new one. Revocation makes its reports ineligible.

```bash
docker compose exec -T webserver python manage.py import_patch_observations revoke --key-id "$KEY_ID"
```

## Acceptance checks for a disposable project

1. Import an applicable feed. Compare one CVE, product, fixed version and advisory link to the original publisher page. Confirm the public CVE page contains no test asset identifiers.
2. Preview and confirm an exact release mapping. Check that the asset is visible only to authorized project members. Confirm that a different platform does not inherit the fix.
3. Compare inventory at or above the fixed version with no signed report. It must remain unverified. Import a valid observation, verify the displayed reason and repeat the same import to confirm idempotency.
4. Repeat after an approved update and activation. Check that fresh, matching evidence supports the applicable remedy. Retest after changing the inventory revision or revoking the disposable project key. The earlier evidence must no longer verify the fix.
5. Check worker logs and source freshness independently. Leave ordinary CVE references available when a source has no applicable record.

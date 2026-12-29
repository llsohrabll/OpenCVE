# Nightwatch

**[Open the illustrated handbook](docs/README.md)** for setup, analyst workflows and troubleshooting. Choose a [screen or route](docs/routes.md), [connect a mail relay or bot](docs/notifications.md), [configure AI](docs/selection-ai.md), or check [what was tested](docs/verification.md).

For full-text search across the handbook, extract the repository ZIP and open `docs/index.html` in your browser. Keep the `images` and `examples` folders alongside it. GitHub shows the HTML source in its file viewer.

See the [security upgrade guide](SECURITY-UPGRADE.md) for deployment changes, token scopes, backup and recovery steps, and the Airflow support status.

A self-hosted OpenCVE **3.1.0** distribution for an internal security team. This checkout contains the customized Django application, the Airflow workflows, Docker build files and an installer. A new host builds its own images. It does not need an existing OpenCVE server, a parent image from another installation or a key to another private repository.

| Feature | Where to find it |
| --- | --- |
| Public CVE overview | `/overview/` with 24 hours selected by default, 7-day and 30-day presets, rolling windows and UTC dates up to 90 days |
| Search and charts | Filter by ecosystem, vendor, product, title or CVE ID. Open a time interval, severity, CWE or EPSS band to inspect records. |
| Analytics & reporting | [Compare projects, forecast workload and download Persian PDF or Excel reports](ANALYTICS.md) at `/analytics/` |
| Company analytics | `/company/`, `/company/compare/` and `/company/kev/` after creating an organization and an accessible project |
| Needs attention | `/attention/` opens after ordinary sign-in. Dashboard remains available in the sidebar. |
| AI Manager | [Configure and verify an organization’s AI endpoint](AI-MANAGER.md) at `/admin/ai-manager/`. Review Persian samples and individual project CVEs. |
| Persian intelligence | [Enable automatic drafts for selected projects](AI-MANAGER.md#automatic-persian-drafts) at `/admin/ai-manager/?tab=projects`. Inspect evidence, Persian analysis and message previews in `?tab=intelligence`. |
| Backup & recovery | [Set up the host agent and test an isolated restore](RECOVERY.md) under **Settings → Backup & recovery**. Scheduled backups start off. |
| Audit logs | [Inspect organization activity, export a filtered CSV and manage retention](RECOVERY.md#audit-logs) under **Settings → Audit logs**. |
| Notifications | [Connect SMTP, Telegram and Bale](NOTIFICATIONS.md) in the sidebar. Verify recipients, route project events, review Persian drafts and track deliveries. |
| Smart CVE selection | [Compare project matches and review selection rules](#smart-cve-selection) at `/selection/` |
| Asset inventory | `/inventory/` with organization-managed imports and project access |
| Account | `/login/`, signed-in password changes and MFA. Public signup and self-service password recovery are disabled. |
| Appearance | Nightwatch branding, responsive navigation and a light or dark theme saved in the browser |
| System health | Active staff superusers can review hardware, imports and incidents at [Administration → System health](#administrator-system-health). |

## Smart CVE selection

Sign in and open **Workspace → Smart CVE selection** at `/selection/`. This is a local preview and rule editor. It makes no AI calls, creates no review queue entries and sends no messages. Existing project notifications and automations continue independently.

1. Choose an organization in the sidebar. On first use, the seven-day preview compares **Products** and **Vendors** when present. New projects start **Off**. Check any accessible projects and choose 24 hours, 7 days or 30 days. Disabled and empty projects are shown with a reason.
2. Open **View rule**. Try **Preview only** for Products. Select one or more events. Leave the subscription list unchecked to follow the whole project, or restrict it to specific subscribed vendors or vendor/product pairs. Review the projected matches and confirm to save. The review expires after 15 minutes. A rename keeps the policy. Removing a subscription prevents further matches against that entry.
3. For Vendors, try **CVSS 9**, exclude unscored CVEs and inspect the resulting volume. To measure newly exploited CVEs at any severity instead, clear the minimum, include unscored CVEs and select **Added to CISA KEV**. Different event types are alternatives. All risk filters must pass. EPSS is entered as a percentage, so 2.5 means 2.5%. A minimum excludes missing EPSS. CVSS uses the dashboard order of 3.1, 4.0, then 3.0.
4. Compare the projects together. Counts before and after filtering are project–CVE pairs. Each qualifying CVE appears once, with its matching subscriptions and events. History is an estimate based on today's subscriptions and scores. The last successful sync is available when the OpenCVE Airflow database is shared.
5. **Selected matches** uses saved filters for future selection. **All matches** resets filters. **Off** preserves them. For bulk changes, run a preview first, then expand **Change selection** and review each proposed rule. Saving requires permission to manage project automations. Changing a rule resets its start time. Historical previews never authorize backfill.

The selector in [selection.py](web/dashboards/selection.py) uses the local catalog and change history. It recognizes publications, new subscription matches, KEV additions, upward CVSS crossings, changed affected products or CPEs, explicit patch references and rejection or withdrawal markers. Unrelated text changes and routine EPSS refreshes do not qualify. Verify any proposed fix against the vendor advisory. Events without sufficient local evidence are omitted. The preview flags unavailable history. CVEs no longer associated with any current subscription cannot qualify.

For an upgrade, run the usual Docker web initialization to apply `dashboards.0004_selection_policy` and collect static assets. This adds one table without modifying subscriptions. Run `python manage.py test dashboards.test_selection` against a disposable PostgreSQL instance. Future consumers should pass fresh permission-scoped projects from one organization to `select(projects, start, end)` with a half-open interval up to 30 days. It excludes Off and Preview only policies, enforces activation times and returns a stable key per organization, CVE and latest qualifying event. The AI and notification workers recheck current project permissions and selection before acting.

## Public overview

Open **Overview** without signing in. The ecosystem bar compares Windows, Linux, Web, Services, Network & VPN, and Cloud & containers. A selection narrows the totals, publication trend, severity, most common weaknesses, exploitation likelihood and CVE list. Vendor and ecosystem charts keep the full time range for comparison. Select a chart interval or count to inspect its CVEs, then sort by newest, highest CVSS or highest EPSS.

- **Product matches** use the [catalog rules](web/dashboards/ecosystems.py). **Text only** means the title or description mentions the ecosystem but its products did not match. Verify the affected versions before taking action.
- A CVE can belong to several groups. Each chart counts it once and scales to its own peak. Choose **Linux (vendor)** for vendor-specific results or **Linux** for the ecosystem, including distributions.
- **Top weaknesses** counts distinct CVEs per CWE. **EPSS** shows the current [FIRST estimate](https://www.first.org/epss/) for exploitation over 30 days. Missing scores have their own category. **CISA KEV** uses [known exploitation](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) recorded in the catalog.
- The public dashboard uses catalog data only. It reads no organization subscriptions, asset inventory or private project data.

### Compare changes

Use **Changes and priorities** on the overview or inside Company insights. The vendor heatmap counts each CVE once per vendor. Trending products rank by absolute increase over the preceding equal interval. A positive count after zero is marked **New**. The all-ages KEV page ranks products by total instead. The CVSS versus EPSS plot groups overlapping points in one-point CVSS ranges and variable EPSS intervals that expand the lower probabilities. Open a dot, count or data row to inspect the matching records. Company charts use database aggregates and 20-row pages.

Both dashboards select the first valid score from CVSS 3.1, 4.0 and 3.0, in that order. Zero is a scored result. Missing scores remain unscored. Attack vector and privileges use that same version's vector. **Unknown** includes missing or unsupported values. Publication counts use the catalog creation time. The separate [CISA KEV](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities_schema.json) timeline counts addition dates across every UTC calendar day touched by the selected range. A rolling 24-hour window can touch two dates. A listing records when CISA added the CVE, which may be later than the first exploitation.

Expand **9 more ecosystems** for additional groups. Active staff superusers can preview and enable up to 50 extra exact catalog rules at `/admin/classification/`. Review the affected records first. Preview links expire after ten minutes. Custom rules apply to the public site. Never enter private identifiers there.

## Asset inventory and review

1. An organization owner or administrator opens **Asset inventory**, selects the project allowed to see the records and downloads the CSV template. Use one stable ID per asset and product pair. Include the exact catalog vendor and product, installed version, environment, exposure and service owner. Optional fields include platform, package identifier, build, business importance and advisory evidence.
2. Upload UTF-8 CSV, [CycloneDX JSON](https://cyclonedx.org/docs/1.6/json/) components or [SPDX 2.x JSON](https://spdx.github.io/spdx-spec/v2.3/package-information/) packages. Use up to 500 records or 1 MiB per file. For SBOM files supply the system ID and ownership details. Component IDs derive from system ID, vendor and product name. Use distinct CSV IDs for multiple versions of one product. Normalize missing or nonstandard suppliers against the catalog before import.
3. Review the proposed changes and download invalid rows. Confirmation applies only valid changes. Missing rows leave existing inventory intact. The CSV action `remove` archives the specified ID. The uploader can confirm a preview for one hour. Unapplied previews expire after a day. Open an applied batch under Recent imports to reverse it. Resolve conflicting newer changes first. Reversals keep audit history. Re-activated findings require review again.
4. The `inventory-worker` reads local provider data in batches and revisits completed assets for updates about every 15 minutes. A candidate requires the exact vendor and product pair. The matcher checks available [NVD configurations](https://nvd.nist.gov/developers/vulnerabilities) and [CNA version evidence](https://cveproject.github.io/cve-schema/schema/docs/). It handles explicit versions and dotted numeric ranges. Complex prerequisites, uncertain version ordering and distribution backports require human review. Missing evidence is unknown. An empty result can also indicate incomplete catalog coverage.
5. In **Needs attention**, select an asset and CVE to check evidence. The asset's project controls access. Overlapping subscriptions add links only for projects visible to the viewer. Contributors and administrators can choose a project analyst, set one deadline, record evidence, resolve, accept risk with a review date or reopen an issue. Existing project trackers seed assignments and open states. Notes and tracker changes stay asset-specific unless explicitly shared with the access project. Shared trackers cannot be overwritten from a multi-asset review.
6. Urgent work includes KEV listings and qualifying critical internet-facing matches. Other elevated exposure, importance, high severity or EPSS of at least 10% can trigger high priority. Organization administrators can change the default 2, 7 and 30 calendar day targets. Missed deadlines and expired exceptions escalate in the queue. **My alerts** groups urgent or overdue work and upcoming reviews by accessible project for the assigned user. Administrators also see unassigned alerts and expiring exceptions. Asset data stays inside the application. Existing project email and webhook automations remain independent.

### Upgrade notes for inventory

The inventory upgrade adds six tables and a concurrent index for the KEV timeline during web initialization. Preserve PostgreSQL, including imported asset data and decisions, in protected backups. No sample assets or new recipients are configured. To exercise the integration suite in an isolated test stack, run `python manage.py test dashboards.test_operations` with a disposable PostgreSQL service and permission to create a test database.

## Install

Use a fresh **Linux x86-64 or ARM64** host with Docker Engine, Docker Compose v2.24 or newer, Git and Python 3.10 or newer. Keep all commands in the repository root. Allow space for five full data repositories, PostgreSQL, images, working files and backups. For planning, start with 8 CPU cores, 16 GB RAM and 150–250 GB of expandable SSD storage. Capacity depends on feed growth and retention.

The first build needs outbound HTTPS for the official Docker images, Debian packages and Python downloads. Synchronization needs GitHub and MITRE. This is a standalone source package with online builds and live feeds. Fully disconnected installations need an internal source for images, packages and data.

### Company deployment

Create an internal DNS name and arrange for a TLS reverse proxy on the same host. Replace the illustrative hostname with your own. Clone with an identity that has read access, or extract an archive of the repository.

```bash
git clone git@github.com:llsohrabll/OpenCVE.git
cd OpenCVE
python3 deploy.py init --url https://cve.example.org
python3 deploy.py validate
python3 deploy.py install
python3 deploy.py admin
```

`init` writes unique secrets and the first sync date to the ignored `.env`. It refuses to overwrite an existing file. Store a protected backup. SMTP values in `.env` serve legacy Airflow actions and incident alerts. Configure Notifications Center connections in the admin interface after installation. For another host, generate a fresh environment unless restoring a backup.

`install` builds both custom images, starts the Compose services, initializes Airflow, migrates Django, collects static files and checks the web, proxy, database, cache and workflow imports. It then clones the full data feeds, imports the catalog and enables the four scheduled workflows. Leave time for the first import. The feeds are large. Repeating `sync` after a failed download or import is supported. A completed import is marked in PostgreSQL.

`admin` interactively creates a verified OpenCVE administrator. It never writes the chosen password into this repository. Open `https://cve.example.org/login/`, create the organization and first project during onboarding, and subscribe to the products you manage. This is a clean deployment. Users, subscriptions, project data, dashboards saved by users, and existing credentials are not copied from an earlier installation.

### Default monitoring projects

New organizations get two editable projects alongside the project you configure during onboarding.

| Project | What it tracks |
| --- | --- |
| **Vendors** | All catalog products for 32 vendors, including Microsoft, Linux, Cisco, Fortinet, VMware and Red Hat. |
| **Products** | 89 vendor and product pairs, including Microsoft IIS, React and its server packages, PHP, Linux kernel, OpenSSL, Windows Server, NGINX, PostgreSQL and Kubernetes. |

The product list includes alternate catalog names so entries such as `facebook / react` and `react / react` both match. A CVE may appear in both projects. A match means the catalog lists a subscribed technology. Check the affected versions against your inventory.

After upgrading an existing deployment, open **Projects** as an organization owner or admin and choose **Add Vendors and Products with subscriptions**. The button lists only missing projects. A project with a matching name, including a different capitalization, keeps its settings. You can edit subscriptions under each project's **Subscriptions** tab. To receive alerts, configure a notification and an automation for the desired project.

The [default subscription lists](web/projects/services/defaults.py) use catalog identifiers. Subscriptions begin matching as the CVE import runs. Changes to the lists apply to newly created projects.

### Upgrade an existing deployment

New installations use the Compose project name `nightwatch-opencve`. Before replacing an older checkout, run `docker compose ls` and note the existing project name. Preserve the existing `.env` and set `COMPOSE_PROJECT_NAME` in it to that exact name so Compose reuses the original volumes. Keep the existing feed storage mode. Back up the data before upgrading, then run `python3 deploy.py build`, `python3 deploy.py up` and `python3 deploy.py check`.

### Choose a feed storage mode

The default `full` mode uses Git checkouts with upstream history. If the disk cannot hold a duplicate working tree for every vendor, choose `packed` during initialization. Use this command in place of the previous `init` command, then run `validate`, `install` and `admin` as usual.

```bash
python3 deploy.py init --url https://cve.example.org --feed-storage packed
```

Packed mode runs the same services and imports the current catalog from all publication years. It checks out the full current OpenCVE KB with the latest 96 commits. It downloads the current NVD, MITRE, Red Hat and Vulnrichment snapshots as Git objects. The CVE detail page reads these JSON records locally with `git cat-file`. Hourly updates advance each provider branch without unpacking a second copy of the files.

Keep `FEED_STORAGE` unchanged for the lifetime of the repositories volume. The initial local history is shorter in packed mode. Both modes accumulate Git history, Airflow logs and database records over time. Monitor free space and inodes with `df -h` and `df -i`. The installer checks a minimum amount of free space before each clone. Actual download sizes vary. Use expandable storage in production.

### Local preview before downloading feeds

On a different, fresh checkout, use the local defaults. This preview starts the same stack with an empty database. It is also a useful deployment check before a large import.

```bash
python3 deploy.py init
python3 deploy.py build
python3 deploy.py up
python3 deploy.py check
```

Browse to [the local overview](http://localhost:8000/overview/). Continue with `python3 deploy.py sync` and `python3 deploy.py admin`. For alternative ports, pass `--web-port 18000 --airflow-port 18080` to `init`.

## Network and access

| Service | Default host binding | Purpose |
| --- | --- | --- |
| Nginx | `127.0.0.1:8000` | App and static assets, behind the local TLS proxy |
| Airflow | `127.0.0.1:8080` | Operator interface. Use a secure tunnel for remote access. |
| PostgreSQL and Redis | Compose network only | Persistent database, broker and cache |

Keep both host bindings on loopback. For company access, proxy only the app and preserve the original Host. For example, a Caddy instance on the Docker host with a company certificate can use the following configuration.

```caddy
cve.example.org {
    tls /etc/caddy/tls/company-fullchain.pem /etc/caddy/tls/company-key.pem
    reverse_proxy 127.0.0.1:8000
}
```

Restrict the proxy to the intended corporate network or VPN. Anyone who can reach the proxy can view the public catalog and overview. To change the hostname, update DNS, the certificate, proxy, `PUBLIC_URL` and `PUBLIC_SCHEME` together, then run `python3 deploy.py up`. The settings constrain Django hosts, CSRF origins, secure cookies and links in email. Use HTTPS for company domains.

Airflow has its own user `airflow` and a generated `AIRFLOW_ADMIN_PASSWORD` in `.env`. It is separate from application login. To reset an application password locally as an authorized operator, run `docker compose exec webserver python manage.py changepassword USERNAME`.

## Notifications Center

For a company relay authorized by IP, open **Settings → Notifications → Channels → + Anonymous relay** and follow the [password-free setup](NOTIFICATIONS.md#anonymous-company-relay).

Open **Notifications → Channels** or **Administration → Notifications**. The [setup guide](NOTIFICATIONS.md) includes the mail administrator checklist, an upgrade procedure, bot setup, verification steps and failure handling. Fresh installs start with no connections or rules. System health reports each provider and the notification worker separately.

## Legacy email notifications

The following Airflow settings apply to the existing project actions. Configure the new Notifications Center in the web interface.

Ask the mail administrator for an approved sender, relay hostname, port, authentication and TLS mode. Both Django account messages and Airflow vulnerability alerts use the following variables in `.env`. For authenticated STARTTLS, fill the two empty credential fields locally. For an IP-authorized relay, leave both empty.

```dotenv
SMTP_HOST=smtp.example.org
SMTP_PORT=587
SMTP_FROM=opencve@example.org
SMTP_USER=
SMTP_PASSWORD=
SMTP_STARTTLS=true
SMTP_IMPLICIT_TLS=false
```

For implicit TLS on port 465 use `SMTP_STARTTLS=false` and `SMTP_IMPLICIT_TLS=true`. Keep certificate checking enabled. If the relay uses a private CA, install its CA certificate in both images before connecting. For values with dollar signs or spaces, use Compose single-quoted dotenv syntax. Do not put credentials in Git, an image or a ticket.

1. Run `python3 deploy.py validate` followed by `python3 deploy.py up` to recreate affected services.
2. In Airflow, manually trigger `check_smtp` with a test recipient and check delivery.
3. In the OpenCVE project, configure subscriptions and an email notification. Confirm the recipient if prompted.
4. In **Automations**, attach the notification as an action to an alert or scheduled report. Try a high-severity alert and a daily summary first.

Mail is unconfigured until a relay is provided. Password recovery stays disabled. AI report summaries have no provider credentials configured. The normal CVE pipeline runs without an LLM.

## Administrator system health

Sign in with an active staff superuser account and choose **System health** in the sidebar or the administration header. The private page is at `/admin/system-health/`. Organization membership, ownership and staff status alone do not grant access. Page refreshes read saved evidence. Only acknowledgement and temporary alert muting change incident records.

| Tab | What to look for |
| --- | --- |
| Overview | Linux host CPU and I/O wait, available RAM, swap and paging, shared storage, free inodes and 1-hour, 24-hour or 7-day charts. The web container has a separate cgroup v2 reading. |
| CVE sources | Compare remote reachability, remote and local Git HEADs, Airflow fetches, the last completed processing interval and the weekly MITRE CWE import. A quiet feed may still be healthy. |
| Services | Django, Nginx, public HTTPS and TLS expiry, PostgreSQL, Redis, Airflow web, scheduler, worker and queue, delivery results and backup evidence. |
| Incidents | Acknowledge an issue, mute its notifications for one hour, resume early and review the last 100 events. Monitoring continues during a mute. |

The non-root `health-monitor` container uses the web image and runs independently of Airflow. It has no published port, Docker socket or container-management commands. It reads four individual Linux host counter files, uses `/etc/os-release` to identify the OS filesystem, and checks the filesystems backing the repositories and health history. It groups shared devices and reads repository revisions without changing files. On Docker Desktop, host metrics describe the Linux VM. Storage outside those filesystems requires a separate host monitor.

The collector uses the deployment's PostgreSQL account in read-only sessions. It stores measurements and incident history in SQLite on the local `health-history` volume. Use a single collector and local volume on one Docker host. Preserve this volume if you need incident history after a restore. The web readiness check also records a stalled collector. If the web service or database is unavailable, the admin page itself may be unreachable.

### Sampling and alert behavior

- Allow two samples for CPU and paging rates. Core checks run every minute, tasks every five minutes and source checks approximately every 15 minutes. Catalog coverage updates hourly. Remote checks use fixed provider URLs with verified TLS, no redirects and a ten-second process deadline. Public HTTPS is checked from the Docker network against `PUBLIC_URL`.
- CPU warnings begin at 80% for ten minutes and critical alerts at 95% for five minutes. Available RAM below 15% for ten minutes or 5% for five minutes triggers the corresponding level. An OOM kill raises a critical incident. Swap occupancy alone does not establish memory pressure.
- Free space below 20% or 10 GiB warns. Below 10% or 5 GiB is critical. Inode thresholds are 15% and 5%. The absolute thresholds can be reduced for small disks. Growth forecasts require at least seven days of readings.
- A missed hourly processing interval warns after two hours and becomes critical after four. The weekly CWE import waits for its own schedule. EPSS and KEV are catalog fields. The coverage panel does not claim independent connectivity to those services.
- Each condition has one active incident. External alerts are off by default. When enabled, the collector reports opening, escalation, recovery and six-hour critical reminders. Recovery requires three consecutive healthy observations. No project recipients are reused. Project delivery names are represented by opaque IDs.

### Optional configuration

Add only the required fields to the existing protected `.env` and run `python3 deploy.py up`. Existing deployments must first follow the upgrade instructions and rebuild **both** images. Health history uses its own volume. The inventory migrations are separate.

| Setting | Default | Effect |
| --- | --- | --- |
| `HEALTH_PAGE` | `true` | Set to `false` to hide the admin route and links. |
| `HEALTH_PROBES` | `true` | Set to `false` to skip external Git, MITRE and site probes. Local service and task checks continue. |
| `HEALTH_SHARED_ROOT` | `false` | Enable the extra Docker, PostgreSQL and Airflow labels only after confirming those volumes share the OS device. |
| `HEALTH_FREE_WARN_GIB`, `HEALTH_FREE_CRIT_GIB` | `10`, `5` | Absolute thresholds in GiB. Set both to zero to use percentages only. |
| `HEALTH_RAW_HOURS`, `HEALTH_SUMMARY_DAYS`, `HEALTH_INCIDENT_DAYS` | `24`, `30`, `90` | Retention for raw minutes, 15-minute summaries and resolved incidents. |
| `HEALTH_BACKUP_HOURS` | `0` | Expected hours between successful backups. When enabled, missing evidence is unknown. One missed interval warns and two are critical. |
| `HEALTH_EMAIL` | Empty | Designated operations recipient. Requires working SMTP with STARTTLS or implicit TLS. |
| `HEALTH_SLACK`, `HEALTH_WEBHOOK` | Empty | Operator-approved HTTPS Slack or generic webhook destination. The JSON body has a `text` field. Keep URLs private. |

After a backup completes successfully, have that job run `docker compose exec -T health-monitor python -m monitoring.runner backup`. After a verified recovery exercise, run the same command with `restore`. These commands record evidence only. They never perform backups or restore data.

For independent uptime monitoring, run the following check on a second machine from this checkout's `web` directory. Schedule it with your existing external monitoring service and alert on a nonzero exit. The check requires Python 3.10+ and no database or application secrets.

```bash
PUBLIC_URL=https://cve.example.org python3 -m monitoring.watchdog public
```

To stop telemetry without losing the volume, run `docker compose stop health-monitor` and disable the health page in the deployment configuration. The stopped collector is visible as stale until disabled. Running `deploy.py up` starts the collector again.

## Operations

| Command | Purpose |
| --- | --- |
| `python3 deploy.py status` | List running services |
| `python3 deploy.py check` | Verify the running app and Airflow connections without sending mail |
| `python3 deploy.py stop` | Stop services and keep volumes |
| `python3 deploy.py up` | Start previously built images or apply runtime configuration |
| `python3 deploy.py build` | Rebuild both images from this checkout |
| `python3 deploy.py sync` | Finish the first import and enable updates |
| `docker compose logs --tail 100 airflow-scheduler airflow-worker` | Investigate workflow failures |

Airflow handles subsequent updates. The scheduler checks the feeds hourly. If a clone was interrupted, inspect the named `.partial` directory in the repositories volume before moving it aside. Rerun `sync`. Avoid concurrent installs or manual feed edits while workflows are running.

**Backups** should include the release commit, protected `.env`, PostgreSQL, and a consistent snapshot of the repositories volume. Retain the Fernet key when restoring Airflow. Quiesce writes and take a database backup before upgrades. The following example uses a Linux shell and stores the archive outside the checkout.

```bash
umask 077
docker compose exec -T postgres pg_dump -U opencve -Fc opencve > "../opencve-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Test restores on an isolated host. Preserve the same Compose project name when reusing volumes. `docker compose down -v` destroys the volumes. Avoid using it for an upgrade. To update the customized app, test a new release on a separate host, then run `build`, `up` and `check`. The upstream installer can replace custom images and is not part of this package.

## Reproducibility and validation

- Application and workflow sources are included here, based on [OpenCVE v3.1.0](https://github.com/opencve/opencve/tree/ac23bab8eca24c6bc5476c3e34f175a04c022b91). The original license is included in [LICENSE](LICENSE). Review its additional use grant before offering the service to third parties.
- Each Docker base and infrastructure image uses a SHA-256 digest. The two `requirements.lock` files pin Linux Python 3.12 packages with hashes. The corresponding `requirements.txt` and `constraints.txt` files document resolver inputs. Keep the lock files synchronized when updating dependencies.
- The application source and Python versions are pinned. Live CVE data, generated secrets, installation timestamps and Debian packages can vary, so image bytes may differ across builds.
- Run `python3 -m unittest discover -s tests -v` for source, configuration, secret generation and Compose tests. The GitHub Actions workflow **Verify clean Docker install** runs on demand. It builds both images, checks a clean database and tests private pages using a rolled-back account. It skips full feed downloads and real email.
- The [Inter font license](web/static/nightwatch/INTER-LICENSE.txt) and upstream attributions remain in this distribution.

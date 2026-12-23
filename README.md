# Nightwatch

A self-hosted OpenCVE **3.1.0** distribution for an internal security team. This checkout contains the customized Django application, the Airflow workflows, Docker build files and an installer. A new host builds its own images. It does not need an existing OpenCVE server, a parent image from another installation or a key to another private repository.

| Feature | Where to find it |
| --- | --- |
| Public CVE overview | `/overview/` with 24-hour, 7-day and 30-day presets, rolling windows and UTC dates up to 90 days |
| Search and charts | Filter by ecosystem, vendor, product, title or CVE ID. Open a time interval, severity, CWE or EPSS band to inspect records. |
| Company analytics | `/company/`, `/company/compare/` and `/company/kev/` after creating an organization and an accessible project |
| Account | `/login/`, signed-in password changes and MFA. Public signup and self-service password recovery are disabled. |
| Appearance | Nightwatch branding, responsive navigation and a light or dark theme saved in the browser |

## Public overview

Open **Overview** without signing in. The ecosystem bar compares Windows, Linux, Web, Services, Network & VPN, and Cloud & containers. A selection narrows the totals, publication trend, severity, most common weaknesses, exploitation likelihood and CVE list. Vendor and ecosystem charts keep the full time range for comparison. Select a chart interval or count to inspect its CVEs, then sort by newest, highest CVSS or highest EPSS.

- **Product matches** use the [catalog rules](web/dashboards/ecosystems.py). **Text only** means the title or description mentions the ecosystem but its products did not match. Verify the affected versions before taking action.
- A CVE can belong to several groups. Each chart counts it once and scales to its own peak. Choose **Linux (vendor)** for vendor-specific results or **Linux** for the ecosystem, including distributions.
- **Top weaknesses** counts distinct CVEs per CWE. **EPSS** shows the current [FIRST estimate](https://www.first.org/epss/) for exploitation over 30 days. Missing scores have their own category. **CISA KEV** uses [known exploitation](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) recorded in the catalog.
- The public dashboard uses catalog data only. It reads no organization subscriptions, asset inventory or private project data.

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

`init` writes unique secrets and the first sync date to the ignored `.env`. It refuses to overwrite an existing file. Store a protected backup. Edit SMTP values before installation if you plan to use notifications. For another host, generate a fresh environment unless restoring a backup.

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

## Email notifications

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

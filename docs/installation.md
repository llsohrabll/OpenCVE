# Install and upgrade OpenCVE with Docker

[Documentation home](README.md) · [Service health and operations](operations.md) · [Package overview](../README.md)

Use this guide on the Linux host where Docker runs. All commands start in the directory containing `compose.yaml` and `deploy.py`. Replace `cve.example.org` and example ports with your deployment values. Examples use a fresh installation unless marked as an upgrade.

| I want to… | Go to |
| --- | --- |
| Install from Git or a ZIP | [Prepare the host](#prepare-the-host) |
| Preview the interface before downloading feeds | [Local preview](#local-preview) |
| Run a company instance | [Company installation](#company-installation) |
| Choose a smaller feed checkout | [Feed storage](#feed-storage) |
| Set a domain, certificate or proxy | [DNS and HTTPS](#dns-and-https) |
| Find the login or recover an account | [First administrator](#first-administrator) |
| Change a port, secret, mail server or worker setting | [Configuration reference](#configuration-reference) |
| Check services, schedule or data location | [Containers and volumes](#containers-and-volumes) · [Scheduled jobs](operations.md#scheduled-jobs) |
| Upgrade or undo a release | [Safe upgrade and rollback](#safe-upgrade-and-rollback) |
| Diagnose an empty catalog or failed launch | [Installation troubleshooting](#installation-troubleshooting) |

## Prepare the host

1. Use a Linux x86-64 or ARM64 host, Docker Engine, Docker Compose v2.24 or newer, Git and Python 3.10 or newer. The collector reads Linux host counters. Docker Desktop reports its Linux VM.
2. Start capacity planning around 8 cores, 16 GB of RAM and 150–250 GB of expandable SSD space. These are estimates. Allow space for five Git repositories, working copies, PostgreSQL, Redis, build layers, logs, encrypted backups and an isolated restore. Check both bytes and inodes on the actual Docker storage device.
3. Arrange outbound access for image pulls, Debian and Python packages, GitHub Git over HTTPS and MITRE CWE at `cwe.mitre.org`. The source archive includes application code and templates. A disconnected network also needs local provisioning for images, dependencies and data sources. AI, chat providers and SMTP are optional integrations.
4. Choose a DNS name, a TLS certificate and the trusted reverse proxy for company use. Anyone who can reach the site can access the public feed, overview and catalog. Use network restrictions for an internal deployment.
5. Check the existing projects on this Docker host. A second checkout can reuse volumes because the package declares a fixed Compose project name. Prefer a separate host for a trial. If sharing a host, assign distinct project names and ports, and account for the shared image tags before building.

```bash
python3 --version
git --version
docker version
docker compose version
docker compose ls
docker info --format '{{.DockerRootDir}}'
df -h
df -i
```

Clone the release tag or extract the [Nightwatch 1.1.0 ZIP](https://github.com/llsohrabll/OpenCVE/releases/download/v1.1.0/Nightwatch-1.1.0.zip) and enter its `OpenCVE` directory. Keep the checkout and its generated configuration writable only by trusted operators. A host running the optional recovery service executes code from this directory with Docker privileges.

```bash
git clone --branch v1.1.0 --depth 1 https://github.com/llsohrabll/OpenCVE.git
cd OpenCVE
git rev-parse HEAD
python3 deploy.py --help
```

Record the Git commit or the release archive checksum. A fresh copy has no users or private configuration. The CLI generates the installation's credentials locally.

## Local preview

On an unused installation, start the normal services with an empty database. This lets you inspect the theme and login page before the first full catalog import.

```bash
python3 deploy.py init
python3 deploy.py validate
python3 deploy.py build
python3 deploy.py up
python3 deploy.py check
```

Visit `http://localhost:8000/overview/` on the Docker host. For alternate ports use `python3 deploy.py init --web-port 18000 --airflow-port 18080` **in place of** the first command. The default local URL follows the chosen web port. To populate this instance, continue with `python3 deploy.py sync`, then `python3 deploy.py admin`. A working preview can legitimately have no CVEs.

## Company installation

Prepare [DNS and HTTPS](#dns-and-https) and decide on [feed storage](#feed-storage) first. Use one initialization command.

```bash
python3 deploy.py init --url https://cve.example.org
python3 deploy.py validate
python3 deploy.py install
python3 deploy.py admin
```

| Stage | What happens | How to tell it worked |
| --- | --- | --- |
| `init` | Creates a mode-0600 `.env` with new random keys, a UTC start date and network defaults. Refuses to overwrite any existing file. | A protected `.env` exists. Back it up outside the checkout. |
| `validate` | Parses the expanded Compose configuration, checks origin, proxy IP, database password format, feed mode, SMTP options and published bindings. | The validation message appears. DNS, certificate trust and provider accounts require separate checks. |
| `install` → `build` | Builds the web and Airflow images used by multiple services. | Both builds finish on the host. A locked package download or disk error stops the install. |
| `install` → `up` | Starts dependency services, initializes Airflow, applies Django migrations, collects static files and waits up to 600 seconds for service readiness. | `docker compose ps --all` shows the two initialization jobs exited successfully and the long-running services are running. |
| `install` → `check` | Tests routes, login, proxy configuration and assets, verifies Airflow 3.4.1, checks the import and registration of five DAGs, and queries PostgreSQL and Redis. | `Stack checks passed`. Two deliberate invalid overview requests may produce HTTP 400 log entries. |
| `install` → `sync` | Seeds all five repositories, imports current CVEs and unpauses four scheduled workflows. | The import reports a CVE count or an existing completed import. The terminal reports the workflows enabled. |
| `admin` | Prompts for the first application administrator. | `Administrator created and confirmed`. |

**The first sync can take much longer than startup.** Keep the operator session available. Check progress on the terminal and free space on the host. The installer will only reach the final stage if all earlier stages succeed. A site can pass its stack check before any catalog rows exist.

### Verify first use

- Open `/login/` and `/overview/` from an intended user's network. Confirm the certificate, logo and theme. Test the public site from the Docker network separately under **System health → Services**.
- Open `/cve/?catalog=1`. Search for a CVE visible on the overview and open its detail page. Confirm the title, timestamps, product details and available source evidence.
- Sign in as the operator. Create an organization and first project during onboarding. Review the starter **Vendors** and **Products** subscriptions before using them to send alerts.
- Open `/admin/system-health/?tab=sources`. Compare feed reachability with the last completed processing interval. Wait for the first scheduled interval before judging import freshness. The weekly CWE import can have a longer wait.
- Leave outbound channels and AI drafting off until the organization has authorized the destination and an owner has tested it. Follow the [AI guide](../AI-MANAGER.md) and [Notifications guide](../NOTIFICATIONS.md) for enrollment.

## Feed storage

Choose at initialization. Both modes run the same services and import the current catalog across publication years.

| Mode | KB checkout | Other four feed repositories | Use when |
| --- | --- | --- | --- |
| `full`, default | Full working tree and history | Git working trees with history | Capacity permits full local copies and historical investigation. |
| `packed` | Current working tree with the most recent 96 commits at installation | Single-branch snapshots with an initial depth of one and no populated working tree. Provider JSON is read from Git objects. | You can accept shorter initial history and need to reduce duplicate file storage. |

```bash
python3 deploy.py init --url https://cve.example.org --feed-storage packed
```

The seed process checks for at least 6 GiB free before each full clone or 2 GiB before each packed clone. Actual capacity requirements can be much larger. History, logs and database rows continue to grow in both modes. Keep `FEED_STORAGE` unchanged while reusing the repositories volume. A packed provider directory containing mostly `.git` can be healthy.

## DNS and HTTPS

The package publishes Nginx on `127.0.0.1:8000` and the Airflow API server and operator UI on `127.0.0.1:8080` by default. Keep both bound to loopback. Never proxy the Airflow port or its `/execution/` path through the public site. PostgreSQL and Redis remain on the Compose network.

1. Point the company hostname to the trusted TLS proxy. Install the matching certificate chain and restrict access to the intended networks.
2. Forward application requests to Nginx using the configured web port. Preserve the original Host. Overwrite the forwarded scheme and supply the actual client address through the trusted proxy. Redirect public HTTP to HTTPS.
3. Set `TRUSTED_PROXY_IP` in `.env` to the single socket peer the internal Nginx sees for that proxy. A host proxy can appear as the Docker bridge gateway. Confirm it from deployment records. The default is `127.0.0.1`. Incorrect trust can cause different clients to share a rate limit.
4. Verify `PUBLIC_URL=https://cve.example.org` and `PUBLIC_SCHEME=https`. The origin has no path, trailing slash, user information, query or fragment. A custom public port belongs in the origin, for example `https://cve.example.org:8443`. The internal host binding can still be `8000`.
5. After changing an existing configuration, run `python3 deploy.py validate` followed by `python3 deploy.py up` and `python3 deploy.py check`. Check links from a real client.

Example Caddy site on the host, using a certificate already issued by the company.

```caddy
cve.example.org {
    tls /etc/caddy/tls/company-fullchain.pem /etc/caddy/tls/company-key.pem
    reverse_proxy 127.0.0.1:8000
}
```

To verify the public login and self-hosted email font response, use a machine on the intended recipient network.

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' https://cve.example.org/login/
curl -fsSI https://cve.example.org/static/mailfonts/v16.1.0/Vazir.woff2
```

Expect success, `font/woff2` and a public cross-origin header for the font. Only the versioned mail font files need that cross-origin exception. The company proxy should preserve it. Custom fonts also depend on email client policy. See [Email typography](../NOTIFICATIONS.md#email-typography).

## First administrator

`python3 deploy.py admin` asks for a username, unique email address, password and confirmation in an interactive terminal. The command creates a Django staff superuser with a verified primary email. There is no shared application password. Sign in at `/login/`.

For an authorized password reset, verify the person's identity through your company's recovery process and record the request. Replace `USERNAME` with the existing application username and type the new password at the prompt.

```bash
docker compose exec webserver python manage.py changepassword USERNAME
```

The login page has no password-reset email flow. Have the user confirm access and MFA after the reset. A password change and MFA recovery are separate procedures.

Airflow uses its own Flask AppBuilder (FAB) account. The initializer creates `airflow` with `AIRFLOW_ADMIN_PASSWORD` from the protected environment. If the account exists, the initializer leaves its current password in place. Keep Airflow behind loopback. An authorized remote operator can use an SSH tunnel, adapting the destination port if `AIRFLOW_PORT` changed.

```bash
ssh -N -L 18080:127.0.0.1:8080 operator@docker-host.example.org
```

Visit `http://127.0.0.1:18080` on the operator workstation while the tunnel is open. End the tunnel when finished. Keep the public reverse proxy pointed only at the application.

## Configuration reference

Edit the existing protected `.env` locally. Avoid copying resolved `docker compose config` output into tickets because it can contain expanded credentials. For a syntax-only check use `docker compose config --quiet`. Single-quote values containing dollar signs or spaces when they must be literal. After changes use `validate`, `up` and `check`. A simple container restart does not reread changed Compose environment variables.

### Network and workload settings

| Name | Default from the package | What to change |
| --- | --- | --- |
| `PUBLIC_URL` · `PUBLIC_SCHEME` | `http://localhost:8000` · `http` for local preview | Use the same HTTPS origin and scheme as the external proxy for company domains. These drive login security, generated links and email assets. |
| `WEB_PORT` · `AIRFLOW_PORT` | `8000` · `8080` | Two distinct local TCP ports. Local HTTP preview requires the URL port to match the web port. |
| `TRUSTED_PROXY_IP` | `127.0.0.1` | Set the real proxy peer's single IP address. |
| `COMPOSE_PROJECT_NAME` | `nightwatch-opencve` from Compose | Reuse the exact existing name on upgrades to reconnect the correct named volumes. |
| `FIRST_RUN_DATE` | UTC date at initialization | Airflow start date in `YYYY-MM-DD`. Keep it stable. Backdating can enqueue catch-up runs. |
| `FEED_STORAGE` | `full` | Select `full` or `packed` before seeding. |
| `WORKER_CONCURRENCY` | `4` | Airflow Celery concurrency. Reduce after measuring memory pressure or thrashing. This does not change the dedicated notification or AI workers. |
| `WEB_MEMORY_LIMIT` · `AIRFLOW_MEMORY_LIMIT` | `2g` · `4g` | Per-container limits for services inheriting the web or Airflow settings. The health collector has a separate `240m` cap. |
| `REPORT_MEMORY_LIMIT` / `REPORT_CPUS` | `1g` / `1` | Dedicated analytics and export worker. [Report size and queue limits](../ANALYTICS.md#background-processing-and-limits) remain in effect. |
| `POSTGRES_MEMORY_LIMIT` / `POSTGRES_CPUS` | `3g` / `2` | Watch database latency and memory use during feed imports. |
| `REDIS_MEMORY_LIMIT` / `REDIS_CPUS` | `2g` / `1` | Check queue size, persistence and available memory. |
| `NGINX_MEMORY_LIMIT` / `NGINX_CPUS` | `256m` / `1` | Adjust for proxy traffic after reviewing request rates and response sizes. |
| `HEALTH_*` | See [Health configuration](operations.md#health-configuration) | Set monitoring visibility, probes, retention, disk thresholds and incident destinations independently. |

### Generated secrets and trust

| Setting | Used by | Upgrade rule |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | PostgreSQL, Django, Airflow and services reading PostgreSQL | Preserve the generated 64-character hexadecimal value. Changing a file alone does not reset the password inside an initialized database. |
| `DJANGO_SECRET_KEY` | Web and dedicated workers | Keep it with the database backup. Signed application links and temporary report encryption depend on it. |
| `AIRFLOW_SECRET_KEY` · `FERNET_KEY` | Airflow API sessions and encrypted metadata | Preserve both across rebuilds and recovery. |
| `LOGIN_PROTECTION_KEY` | Web-only offline sign-in verification | Generated by `init` or `login-key`. Preserve the protected environment during upgrades. |
| `AIRFLOW_JWT_SECRET` | Signatures for the Airflow 3 API and task execution | Generate once with `init` or, for an existing installation, `airflow-key`. Keep one 64-character hexadecimal value shared by all Airflow services. Back up the updated file. |
| `AIRFLOW_ADMIN_PASSWORD` | Initial creation of the Airflow operator | Handle later changes through the authorized Airflow account procedure. |
| `AI_SECRET_KEY` · `NOTIFY_SECRET_KEY` | Database encryption of AI and notification credentials | Keep both originals with protected recovery material. Fresh keys cannot read existing encrypted records. |
| `MATRIX_SECRET_KEY` | Database encryption of the optional Matrix sender's tokens and its session store | Separate from the other keys. Generated by `init` or `matrix-key`. Keep the original with protected recovery material. |
| `MATRIX_DESTINATIONS` | Exact approved homeservers for the web and Matrix sender | Empty by default. Example `MATRIX_DESTINATIONS="matrix.example.org:443=10.20.30.40"`. Approve all DNS answers and use the name on the certificate. |
| `COMPOSE_PROFILES` | Optional services | Set `COMPOSE_PROFILES=matrix` to build and run `matrix-worker`. Leave it out otherwise. |
| `AI_DESTINATIONS` | Exact approved routes for the web and AI worker | Empty by default. Example `AI_DESTINATIONS="model.example.org:443/v1=10.4.0.8"`. Approve all DNS answers and use the domain on the certificate. |

On an older installation that never had these features, `python3 deploy.py ai-key` and `python3 deploy.py notifications-key` append missing encryption keys. `python3 deploy.py matrix-key` does the same for the optional [Element channel](notifications.md#element--matrix). They preserve existing entries. If encrypted credentials already exist and a key is missing, recover that key from backup first. For an internal AI certificate authority, place only its public PEM bundle at `docker/ai-trust/ca.crt`. See [AI destination preparation](../AI-MANAGER.md#prepare-a-destination).

### Which SMTP settings should I edit?

| What you want to send | Where to configure it |
| --- | --- |
| Project alerts, reviewed drafts and [automatic High and Critical AI emails](notifications.md#automatic-ai-email) | **Settings → Notifications → Channels**. Use [Anonymous relay](../NOTIFICATIONS.md#anonymous-company-relay) if the mail team authorizes the worker by source IP. |
| Account mail, invitations, legacy project confirmations and Airflow project emails | Protected `.env` SMTP block. |
| Infrastructure incident emails | Protected `.env` SMTP block plus `HEALTH_EMAIL`. This collector always requires STARTTLS or implicit TLS. |

Example for an IP-authorized company relay after the mail team confirms the port, TLS mode and allowed sender.

```dotenv
SMTP_HOST=smtp.example.org
SMTP_PORT=25
SMTP_FROM=monitoring@example.org
SMTP_USER=
SMTP_PASSWORD=
SMTP_STARTTLS=true
SMTP_IMPLICIT_TLS=false
```

Fresh installations start with blank host, From address and credentials, port `587`, STARTTLS enabled and implicit TLS disabled. For authenticated SMTP, add the approved username and password privately. For implicit TLS, use the confirmed port and switch `SMTP_STARTTLS=false` and `SMTP_IMPLICIT_TLS=true`. For a private CA, establish trust in both web and Airflow images. The AI certificate file serves the AI connection only.

Use a single approved test mailbox first. Airflow's manual `check_smtp` task sends real mail through this environment. Notifications Center's **Check connection** performs a connection check, while **Send verification code** sends a real message through the selected channel. Verify the correct system when diagnosing mail delivery.

## Containers and volumes

| Service | Responsibility | First diagnostic |
| --- | --- | --- |
| `postgres` | PostgreSQL 15 application and Airflow database. The initialization script creates `pg_trgm` and `uuid-ossp`. | Inspect health and free space before retrying migrations. |
| `redis` | Broker and cached workflow data. Celery uses database 1 and OpenCVE's workflow connection uses database 3. | Verify Redis health and the scheduler's connection check. |
| `airflow-init` · `web-init` | One-time setup jobs for Airflow, Django migrations and static collection | Check exit codes with `docker compose ps --all`. Successful jobs exit with code zero. |
| `webserver` · `nginx` | Django application and internal HTTP proxy serving static files | Open `/login/` through the corporate proxy. Compare with `deploy.py check`. |
| `airflow-webserver` | Runs Airflow 3's `api-server` for the operator UI and the internal execution API | Inspect [Airflow health](operations.md#check-airflow-health) and the API logs. |
| `airflow-dag-processor` | Parses and registers the five workflow definitions | Check import errors and the processor heartbeat. |
| `airflow-scheduler` · `airflow-worker` | Schedule work and run it through Celery | Inspect [Scheduled jobs](operations.md#scheduled-jobs). Distinguish a paused workflow from a stopped worker. |
| `report-worker` | Processes queued analytics, PDF and Excel jobs one at a time and removes expired results | Check `docker compose ps report-worker` and [report troubleshooting](reports.md#troubleshooting-reports). |
| `inventory-worker` | Rechecks active assets and escalations. Removes unapplied import previews older than a day. | Look for a running process and recent inventory results. There is no dedicated Compose health check. |
| `ai-worker` | Runs approved connectivity checks, previews and enrolled drafts | Inspect **AI Manager → Activity** and worker status. |
| `notification-worker` | Checks connections, processes delivery work and runs operations journal cleanup | Check **Notifications → History** and worker heartbeat under **System health**. |
| `matrix-worker` | Optional. Sends encrypted messages to approved Element rooms from its own image. Run exactly one. | Check `docker compose ps matrix-worker` and the connection under **Notifications → Channels**. |
| `health-monitor` | Samples host and service counters, records incidents and sends separately configured incident alerts | Check [System health](operations.md#system-health) and the collector log. |

The web and Airflow images serve multiple roles. Rebuild both after pulling source changes. `deploy.py build` also builds the Matrix sender image when that service is enabled. The optional [recovery host agent](operations.md#backup-and-recovery) runs separately through systemd.

| Named volume | Contains | Preservation notes |
| --- | --- | --- |
| `postgres-db` | Application data, accounts, projects, execution records, audit records and workflow metadata | Preserve with matching secrets and application version. |
| `repositories` | Five feed repositories and ingestion evidence | Maintain the original storage mode and matching feed commits for a recovery drill. |
| `health-history` | SQLite health samples, incidents and evidence | Keep local to the same host and use one collector. |
| `redis-data` | Redis state, including work queues | Reconcile in-flight tasks before a cutover to avoid duplicate processing. |
| `airflow-logs` | Workflow task logs | Restrict access and plan separate log retention. |
| `matrix-state` | The Matrix sender's own session keys | Never back up, copy or share it. A copy could repeat encryption keys. Losing it only means connecting a [new session](operations.md#restore-the-matrix-sender). |
| `staticfiles` | Collected web assets and email fonts served by Nginx | Regenerated by `web-init`. A stale copy can cause missing styles or broken previews. |

## Safe upgrade and rollback

Nightwatch 1.1.0 moves from Airflow 2.10.4 to **Airflow 3.4.1**. The first startup migrates Airflow metadata in the same PostgreSQL database as Nightwatch. **Keep the old and new servers, schedulers and workers from sharing a live database or queue.** Apache recommends moving to the final 2.x release before 3.x and specifies a minimum starting version of 2.7. This package supplies the target image and does not install an intermediate 2.x release. See [Apache's migration guide](https://airflow.apache.org/docs/apache-airflow/3.4.1/installation/upgrading_to_airflow3.html) and the [Nightwatch security upgrade notes](../SECURITY-UPGRADE.md).

### Rehearse on an isolated copy

1. Record the current release, images, project name, volume names, feed mode, ports and paused workflows. Use `docker compose ls`, `docker compose images` and `docker compose ps --all` in the old checkout. Preserve the old images, configuration and source for rollback.
2. [Verify a backup](operations.md#backup-and-recovery) with the matching database, secrets, health history and feed files or revisions. Restore a copy to an isolated test host. Block external delivery and AI requests before starting any workers there. Keep its volumes, Redis broker and database separate from production.
3. Rehearse the steps below on the copy. Record migration time, storage needs and any changes required by custom DAGs. For a large task history, allow time beyond the ordinary startup window. Resolve import errors before upgrading the live installation.

### Switch the existing installation

1. Schedule downtime. Block new writes and delivery, let active jobs finish and reconcile queued work. Pause the optional host recovery timer after any active job finishes. In the **old checkout**, run `python3 deploy.py stop` and verify all services stopped with `docker compose ps --all`.
2. Take a final consistent snapshot while writes are stopped. Preserve the original protected `.env`, certificate bundles, database and matching persistent volumes. The built-in backup agent requires running services, so use a host or storage snapshot for this offline step. **Never run `docker compose down -v` during an upgrade.**
3. Put the reviewed candidate files in place. Restore the original `.env` and certificate bundles if switching directories. Keep `COMPOSE_PROJECT_NAME`, `FIRST_RUN_DATE`, `FEED_STORAGE` and the original secret keys, including `FERNET_KEY`. Preserve the recovery unit's checkout path or update the installed unit.
4. From the **new checkout**, run the following commands in order. Stop at the first failure.

```bash
python3 deploy.py airflow-key
python3 deploy.py login-key
python3 deploy.py validate
python3 deploy.py build
python3 deploy.py up
python3 deploy.py check
docker compose exec -T webserver python manage.py migrate --check
docker compose ps --all
```

`login-key` adds a missing [offline sign-in verifier key](level8/login.md). Keep this key private and back up the revised configuration. `airflow-key` adds a missing signing key to an existing environment and preserves a valid entry. Back up the revised `.env` securely. The `build`, `up` and `install` commands also check this key. Run `airflow-key` explicitly before `validate` when upgrading. Do not initialize a new environment over the original.

### Verify and reopen

1. Confirm `airflow-init` and `web-init` completed with exit code zero. Check the [API, scheduler, DAG processor and worker](operations.md#check-airflow-health), five registered workflows and their original pause states. An existing installation can resume scheduled work as soon as services start. Avoid `sync` as a routine upgrade step because it unpauses four workflows.
2. [Compare the web build fingerprint](operations.md#verify-the-installed-web-build). Check login, subscriptions, inventory, a report and both downloads. Verify the last completed import interval and inspect the next scheduled run. Check for catch-up work before reauthorizing outbound traffic.
3. Review notification history and pending work before resuming approved destinations. Reconcile uncertain deliveries with the recipient. Restore access and monitoring. If using the optional recovery agent, [review its installed unit](../RECOVERY.md#host-permissions-and-upgrades), resume the timer and verify a new backup with the updated environment.

### Roll back after a failed migration

Stop the new services and keep outbound traffic blocked. Preserve diagnostics. Restore the **matching pre-upgrade snapshot, original secrets, code and images** in isolation, including the previous database schema. Never start the old Airflow images on a database already migrated to 3.x. Check catalog and queue consistency, reconcile deliveries since the snapshot and verify service health before switching traffic. The legacy automation rewrite in `projects.0013` also requires the original records to recover previous values.

## Installation troubleshooting

| Symptom | Check first | Next action |
| --- | --- | --- |
| Missing or invalid `AIRFLOW_JWT_SECRET` | Confirm the correct protected `.env` is in the new checkout. | For a pre-1.1 environment, run `python3 deploy.py airflow-key` before `validate`. For an existing 1.1 installation, recover the original value from backup. Fix duplicate or malformed entries privately. |
| `airflow-init` fails or startup exceeds the wait limit | Check the migration log and database space and locks. | Confirm all old Airflow processes are stopped. Check if migration is still running before retrying. Keep the pre-upgrade snapshot intact. |
| `Existing .env preserved` | The checkout already has local configuration. | Confirm which deployment owns it and run `validate`. Use an isolated host for a clean trial. |
| `Unexpected network exposure` or origin validation failure | Published IPs, scheme, URL suffix, proxy address and port choices | Keep the supported loopback bindings. Fix the proxy and origin together. |
| Web app opens but the catalog is empty | Did you run only `up` and `check`? Was the seed interrupted? | Check storage, then finish the first import with `python3 deploy.py sync`. |
| `Inspect interrupted checkout` | A `.partial` directory remains from a failed clone. | Check space and connectivity. Confirm no active seed is using it and have the operator preserve the failed staging directory separately before retrying. Keep completed repositories intact. |
| `Another catalog import is running` | The PostgreSQL advisory lock is held. | Wait for the active import. Avoid concurrent installers. |
| HTTP 400 or a login redirect loop | Compare the certificate, original Host, forwarded scheme, `PUBLIC_URL` and `PUBLIC_SCHEME`. | Correct the trusted proxy and reapply settings. Use the actual public hostname for application checks. |
| HTTP 429 or 503 | Shared proxy identity, excessive refreshes or overview contention | Check `TRUSTED_PROXY_IP` and client retry behavior. Respect the retry interval. |
| New code with old JavaScript or missing Vazir | `web-init` exit, static volume, proxy caching and font response | Rebuild and apply the matching release. Confirm `deploy.py check` and the font checks above. |
| Site opens but private history looks new | Compare the original Compose project name and mounted volumes. | Stop the mismatched stack and resolve volume identity before further writes. |
| Scheduled jobs remain idle | Check Airflow workflow states and first import completion. | Follow [Scheduled jobs](operations.md#scheduled-jobs). `sync` unpauses four workflows and can resume authorized outbound actions on an existing installation. |

For initialization failures, review a short local log excerpt. Redact identifying details and secrets before sharing it.

```bash
docker compose logs --tail 80 airflow-init web-init
docker compose logs --tail 80 nginx webserver
docker compose logs --tail 80 airflow-webserver airflow-dag-processor airflow-scheduler airflow-worker
```

[Deployment CLI](../deploy.py) · [Compose service definitions](../compose.yaml) · [Proxy configuration](../docker/default.conf.template) · [Health, audit and recovery](operations.md)

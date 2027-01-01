# System health, jobs, incidents, audit and recovery

[Documentation home](README.md) · [Install and upgrade](installation.md) · [Host recovery procedure](../RECOVERY.md)

Start here if CVEs stopped arriving, an alert did not reach its recipient, or you need proof of a change or backup. Use the same organization throughout an investigation. Health samples, workflow intervals, recovery history and the activity journal use UTC. Scheduled user reports can use their own time zones.

| Question | Where to start | Access in the shipped roles |
| --- | --- | --- |
| Which web release is running? | [Web build](#verify-the-installed-web-build) | Active staff superuser |
| Is the host running out of RAM or storage? | [System health → Overview](#system-health) | Active staff superuser |
| Can the server reach each CVE feed? | [CVE sources](#cve-sources) | Active staff superuser |
| Are the scheduler and workers keeping up? | [Services](#services) · [Scheduled jobs](#scheduled-jobs) | Staff superuser for health, separate Airflow operator account for task details |
| Is SMTP, Telegram or Bale available? | [Notification availability](#notification-availability) | Active staff superuser with an accepted Owner or Admin membership in the selected organization |
| Can I acknowledge or mute a warning? | [Incidents](#incidents) | Active staff superuser |
| Where do I set storage and alert thresholds? | [Health configuration](#health-configuration) | Trusted host operator |
| Who changed a rule or approved a draft? | [Audit logs](#audit-logs) | Organization Owner, with `org.audit_logs.view` |
| Can we restore our latest data? | [Backup and recovery](#backup-and-recovery) | Active staff superuser with an accepted Owner or Admin membership in the selected organization |
| What should I check each shift? | [Operating checklist](#operating-checklist) | Operator and service owner |

## System health

![Host readings and sample age](images/health-overview.png)

**Administration → System health** opens `/admin/system-health/`. The page reads saved measurements from the independent collector. **Refresh** rereads the snapshot. It does not start a network operation, import CVEs, send a message or process queued work. The separate notification panel reads the selected organization's delivery state.

Start with **Sampled** and the age at the top. A sample older than two minutes is stale. Treat measurements below the red banner as historical. The collector stores local SQLite history at `/app/health/health.sqlite3` on the shared `health-history` volume. PostgreSQL downtime can itself stop the private page from opening. Use the host checks below in that case.

```bash
python3 deploy.py status
docker compose ps --all
docker compose logs --tail 60 health-monitor
docker compose exec -T health-monitor python -m monitoring.runner check
```

The last command checks for a sample less than 180 seconds old. It returns an exit status and performs no additional probes. If there is no first sample, check `health-monitor`, the shared volume, available bytes and inodes, and the Linux counter mounts. Keep one collector per installation.

### Verify the installed web build

On **Administration → System health**, expand **Nightwatch 1.1.0 · Web build** under the heading. The release identifies the Nightwatch package. The SHA-256 value identifies the web source used to build the running web image. Both appear even when the collector has yet to record a sample. An active staff superuser can read them.

1. Obtain the exact release ZIP or check out the approved tag. Keep the release asset checksum and the commit ID in your deployment record. For a Git checkout, record the output of `git rev-parse HEAD`. A ZIP installation works without a Git history.
2. From the clean extracted `OpenCVE` directory or Git root, calculate the expected web source fingerprint. Use the same command after applying any approved branding changes.
3. From the active Compose directory, compare that expected fingerprint with the stamped value and the one on System health. Also record the running Docker image ID and its version label.

```bash
# Reviewed source directory
python3 -I web/monitoring/build_identity.py

# Running deployment directory
docker compose exec -T webserver cat /app/opencve/web-source.sha256
docker inspect --format '{{.Image}}' "$(docker compose ps -q webserver)"
docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$(docker compose ps -q webserver)"
```

The two fingerprint commands should print the same 64 hexadecimal characters. The Docker image ID and the ZIP checksum identify different objects and will differ. **Build fingerprint unavailable** means the image has no valid stamp. Check the image version and rebuild from the reviewed source. Do not copy a fingerprint from another installation.

The image build hashes the sorted relative paths and exact bytes of web source files, templates, prompts, packaged assets and dependency lists. Line endings affect this comparison. The fingerprint excludes the scheduler, Compose configuration, host environment, feed records and database. It records build inputs. It cannot authenticate the release publisher or detect changes to a running container after the build.

**Keeping a private brand.** Store local templates, styles and logos as reviewed changes in a private branch or versioned patch set. Record the base commit, the overlay revision and the expected fingerprint of the combined source. Keep credentials and internal deployment settings outside the patch. Reapply the same overlay to the next release in a clean checkout, review conflicts, rebuild and verify the image before switching traffic. Keep the previous image ID and matching overlay for rollback.

### Reading the overview

1. Select the **CPU busy**, **RAM available**, **Storage free** or **Swap used** card to navigate to **Resource history**.
2. Select **1h**, **24h** or **7d**. Choose another metric in the selector and press **Show**. Options include swap activity, database size, import time, interval lag and free space per detected filesystem.
3. Expand **View readings** for the bucket start, low, average and peak. The windows use one-minute, 15-minute and two-hour buckets respectively. Missing measurements appear as gaps. CPU and swap rates require two valid samples.
4. Check **CVE ingestion** for upstream reachability and the last KB processing interval. Consult **Storage** for per-device capacity. The bar is space used. The text includes free space and available inodes. The card shows the most concerning observed device.
5. Check **Web container** separately from the host. A container can approach its cgroup v2 memory limit while the host still has free RAM. The host CPU reading excludes idle time and I/O wait. I/O wait is shown separately.

Examples to bookmark on your own domain.

| Relative URL | View |
| --- | --- |
| `/admin/system-health/?metric=ram&range=24h#history` | Available memory through a full day |
| `/admin/system-health/?metric=lag&range=7d#history` | Import lag across the week |
| `/admin/system-health/?metric=paging&range=1h#history` | Recent swap input plus output in KiB/s |
| `/admin/system-health/?metric=database&range=7d#history` | PostgreSQL database size in GiB |

The monitor groups OS, repositories and health-history mounts by device. A device is counted once. Storage growth estimates need at least seven days of observations. Estimated days remaining assume the recent rate continues. Check separate database, log and backup filesystems directly if they live elsewhere.

### Default thresholds

| Signal | Warning | Critical | First useful check |
| --- | --- | --- | --- |
| CPU busy | At least 80% for 10 minutes | At least 95% for 5 minutes | Compare import time and active workers. |
| RAM available | Below 15% for 10 minutes | Below 5% for 5 minutes or a newly observed out-of-memory kill | Check workload peaks and worker concurrency. |
| Swap activity | Paging with available RAM below 15% for 10 minutes | Paging with available RAM below 5% for 5 minutes | Compare **Swap used** and **Swap activity**. Occupancy can remain high after pressure subsides. |
| Storage | Below 20% free, below 10 GiB or below 15% available inodes | Below 10% free, below 5 GiB or below 5% available inodes | Compare `df -h` and `df -i` on the actual device. |
| Collector | Sample gap over 120 seconds | Over 300 seconds | Check the collector and history volume. |
| Public certificate | Fewer than 30 whole days remain | Fewer than 7 whole days remain | Check the certificate served by the public proxy and its renewal job. |
| Hourly ingestion | Successful interval more than 2 hours behind | More than 4 hours behind | Inspect the oldest failed or retrying prerequisite in Airflow. |
| Weekly CWE sync | More than 6 hours late against its weekly deadline | More than 24 hours late | Check the Monday schedule and MITRE availability. |
| Backup evidence | Age reaches the configured `HEALTH_BACKUP_HOURS` | Age reaches twice that interval | Check the last completed archive and recovery evidence. Disabled by default. |

## CVE sources

![Reachability results by feed](images/health-sources.png)

Open `/admin/system-health/?tab=sources`. Each row answers two different questions. **Reachability** tests access from the collector. **Fetch** or **Import** describes scheduled work in Airflow. Check **Knowledge base processing** below the rows before declaring the catalog current.

| Source in the UI | Upstream | What to compare |
| --- | --- | --- |
| OpenCVE KB | `opencve/opencve-kb` | Remote vs local Git HEAD and the last processed revision |
| CVE List | `CVEProject/cvelistV5` | Fetch status and the local CVE source record |
| NVD mirror | `opencve/opencve-nvd` | Mirror revision and local detail evidence |
| Red Hat mirror | `opencve/opencve-redhat` | Mirror revision and local detail evidence |
| CISA Vulnrichment | `cisagov/vulnrichment` | Current enrichment repository revision |
| MITRE CWE | `cwe.mitre.org/data/xml/cwec_latest.xml.zip` | HTTPS probe and last weekly weakness import |

### Example investigation of a stale catalog

1. Record the last **successful interval** and **completed task** timestamps. An import can finish now while processing an old interval. Its lag is measured against the interval end.
2. If a probe reports DNS, TLS, timeout, provider denial or rate limiting, check network access from the Docker environment. The Git checks read the remote HEAD. MITRE uses an HTTP HEAD request. A successful response proves the probe succeeded, while a full clone or download still needs capacity and network time.
3. If the remote HEAD is ahead of local, inspect the next scheduled fetch and any failures. A temporary difference between hourly runs is normal. Equal revisions and zero CVE writes can indicate an unchanged feed.
4. If a fetch failed, investigate that source first. All five hourly fetches precede KB processing. If the HEADs match but processing is late, inspect the scheduler, worker and oldest queued task.
5. After recovery, confirm the next successful interval and check a known CVE. A manual job alone may not change these health rows because task history selects scheduled runs.

**Catalog coverage** counts records published in the last seven days that contain a CVSS score, EPSS score, product or numbered CWE. The KEV count and latest addition cover the full local catalog. EPSS and KEV are imported fields. There is no separate connectivity test for each one. The coverage snapshot updates about hourly.

## Services

![Service checks and recent observations](images/health-services.png)

Open `/admin/system-health/?tab=services`. Read the detail and timestamp alongside the status. A check can be **Unknown** during initialization, after a first failed probe or when old readings have expired. **Disabled** indicates a check is off or inapplicable. The headline also reflects open incidents, so it can remain elevated while recovery readings accumulate.

| Service or evidence | What it measures | Where to look next |
| --- | --- | --- |
| Django · Nginx | Internal login response and expected marker | Web and proxy health, Host and scheme |
| Public HTTPS · TLS certificate | Configured public login as seen by Docker, plus certificate expiry | Public proxy, DNS, access restrictions, trust chain and a second client network |
| PostgreSQL | Readability, connection usage, latency and database size | Connection pool pressure. The collector flags at least 85% of connection capacity. |
| Redis | PING, memory use, limit and the default queue on Redis database 1 | Review sustained queue growth or pressure above the configured memory budget. |
| Airflow API | Metadata database connectivity reported by the API | Check the API container and PostgreSQL. [Read the health response](#check-airflow-health). |
| Airflow scheduler · DAG processor | Independent heartbeats and coverage as reported by Airflow | Check the matching service. A missing API response makes these checks unknown. |
| Airflow worker | Age of the marker updated by successful Celery pings | Expect less than 150 seconds. Check Redis, the worker and the shared repositories volume. |
| Airflow queue · Import telemetry | Oldest queued task and availability of task evidence | Investigate if queued work exceeds five minutes, especially beyond 15 minutes. |
| Project notifications | Recent legacy automation executions grouped by an opaque channel ID | Review the matching project automation history. Up to three results per channel from the last 30 days are considered. |
| Backup evidence | Time of the last recorded backup and restore test | Compare with the actual latest backup and drill in **Settings → Backup & recovery**. |

Core probes run about every minute. Consecutive probe failures produce **Unknown** on the first observation, **Warning** on the second and **Critical** on the fifth. The collector also applies a streak counter to selected database, scheduler, DAG processor, queue and worker readings. Review the raw details before interpreting the displayed level. Task history and legacy delivery evidence refresh roughly every five minutes. External feeds are probed about every 15 minutes.

### Check Airflow health

The `airflow-webserver` service runs Airflow 3.4.1's API server. It serves the private operator UI, while workers use the internal URL `http://airflow-webserver:8080/execution/` for task execution. A separate `airflow-dag-processor` service loads workflow definitions. Keep those internal endpoints behind the operator boundary.

Run these checks from the active Compose directory. The second command reports only the component status values needed by the collector.

```bash
docker compose ps airflow-webserver airflow-scheduler airflow-dag-processor airflow-worker
docker compose exec -T health-monitor python -m monitoring.probes airflow
docker compose exec -T airflow-scheduler airflow version
```

Look for `"ok": true` and **healthy** for both `scheduler` and `dag_processor`. The API can return HTTP 200 while a required component is down. Check its JSON response and the worker marker separately. The optional triggerer is absent from this stack. [Apache explains the Airflow health fields](https://airflow.apache.org/docs/apache-airflow/3.4.1/administration-and-deployment/logging-monitoring/check-health.html).

| Observation | Action |
| --- | --- |
| API unavailable or metadata unavailable | Check that `airflow-init` exited successfully, inspect the API and PostgreSQL logs and confirm internal access to `/api/v2/monitor/health`. |
| Scheduler healthy but workflow missing | Inspect the processor heartbeat and [DAG import errors](#scheduled-jobs). Verify that the processor and scheduler use the same release. |
| Processor or scheduler degraded | Inspect the affected service for missing heartbeats or incomplete coverage. Wait for fresh samples after startup. |
| Worker online but tasks fail to authenticate | Verify clock synchronization, the internal execution API URL and the shared `AIRFLOW_JWT_SECRET`. Recreate the Airflow services from the same protected environment after correcting configuration. Never print the secret. |
| Queue grows while workers report healthy | Check capacity, broker connectivity and the earliest pending task. Nightwatch tracks the current attempts in Airflow's working set. |

### Notification availability

This panel appears above the health tabs for an eligible administrator in the selected organization. It lists email via SMTP, Telegram, Bale and Element separately, with aliases, last checks, latency when available and enabled recipient counts. **Manage connections** opens the [Notifications Center](../NOTIFICATIONS.md).

- **Not configured** means no connection exists for that provider. **Untested** means it is saved but has no completed check. Select **Check connection** under **Channels** to start periodic checks.
- **Available** records a recent successful provider check. Confirm a test recipient separately to establish actual delivery permission.
- **Stale** means more than 35 minutes have passed since the last check. Look for an offline worker or blocked queue. **Paused** reflects an intentional stop. **Unavailable** indicates the recent check failed.
- **Worker online** requires a notification heartbeat under three minutes old. **Need attention** includes failed, held and uncertain dispatches. Go to **Notifications → History** and reconcile uncertain receipts before retrying.
- **Element** has a separate heartbeat for the Matrix sender. Each room is listed by its alias with its approval, the last accepted message and the latest client result. A room that needs approval does not make the connection unavailable, and a problem with the Matrix sender does not affect the other channels.

## Scheduled jobs

During the first import, Statistics displays **Statistics are being prepared** until the required series exist. If a scheduled workflow has yet to register, the monitor reports **Workflow unavailable** and continues collecting other checks. Confirm the DAG was loaded and inspect its last successful run.

Open the [private Airflow console](installation.md#first-administrator) with its separate operator account. In **DAGs**, locate the workflow by ID. Inspect the time interval, task graph and first unsuccessful task. Keep task logs restricted. They can contain identifying information.

| Workflow ID | Default schedule in UTC | Responsibility |
| --- | --- | --- |
| `opencve` | Every hour on the hour, catch-up enabled | Fetch five Git sources, process KB changes, compute statistics, resolve subscriptions and process legacy project alerts and report actions. One active run at a time. |
| `sync_weaknesses` | Monday 03:00 | Import the current MITRE weakness catalog. No historical catch-up. |
| `clean_reports` | Daily 02:00 | Apply legacy report retention. The shipped Airflow configuration sets `reports_retention` to 12 months. |
| `summarize_reports` | Daily 02:00, catch-up enabled | Legacy daily and completed weekly report summaries. Tasks skip when separate Airflow LLM settings are absent. **AI Manager** and [automatic High and Critical email](notifications.md#automatic-ai-email) use separate Nightwatch workers. |
| `check_smtp` | Manual only | Sends a real test email using legacy SMTP. Supply a single authorized test mailbox. |

`deploy.py sync` unpauses the first four workflows after the initial catalog import. A fresh `build` and `up` alone leave the newly created workflows paused. The following commands inspect state without starting a DAG.

```bash
docker compose exec -T airflow-scheduler airflow dags list
docker compose exec -T airflow-scheduler airflow dags list-import-errors
docker compose exec -T airflow-scheduler python /opt/airflow/verify_dags.py
docker compose logs --tail 60 airflow-dag-processor airflow-scheduler airflow-webserver airflow-worker
```

The verification script checks the Airflow version, DAG imports, registration of all five workflows in PostgreSQL and the Redis connection. It waits up to a minute for registration. Check the latest successful scheduled interval and a matching CVE separately. **Draining** indicates the workflow is winding down. Check the operator's maintenance plan before changing its state.

Scheduled workflows use UTC data intervals. Manual runs without a logical date can lack a data interval in Airflow 3. Nightwatch skips affected interval-based tasks when no window is available. Review pending work before replaying a dated interval because it can involve outbound actions. [Apache documents manual run behavior](https://airflow.apache.org/docs/apache-airflow/3.4.1/installation/upgrading_to_airflow3.html).

The [scheduler configuration](../scheduler/airflow.cfg) also controls legacy notification timeouts and report retention. Changes inside the scheduler build context require a reviewed image rebuild.

## Incidents

![Incident status and available actions](images/health-incidents.png)

Open `/admin/system-health/?tab=incidents`. The collector keeps one active incident per condition. Several failed Git probes can share a **GitHub feeds** incident. Inspect **CVE sources** to identify the individual feeds.

1. Read the incident number, opening time, current severity, detail and proposed next step. Start with the oldest failed dependency when several services report trouble.
2. Select **Acknowledge** to record who is investigating and when. Acknowledgment leaves monitoring and reminders enabled.
3. For planned work, select **Mute for 1 hour** on the affected incident. Monitoring and history continue. **Resume notifications** ends the mute early.
4. Restore the service and check the next readings. Recovery generally takes three consecutive healthy observations. Their cadence depends on the check. A source sampled about every 15 minutes can take much longer to clear than a one-minute host metric.
5. Check **Incident history** for the latest 100 events. Opening, escalation, recovery, acknowledgment, mute and resume appear here. Critical conditions can generate reminders after six hours. The last alert result shows what the collector observed when contacting each destination.

Infrastructure alerts start in the application only. The operator can add dedicated email, Slack or HTTPS webhook destinations. Project recipients, Telegram and Bale routes are managed separately in Notifications. Configure independent uptime monitoring if a host or network outage could prevent the collector from reporting its own failure.

## Health configuration

Turning off public probes retires open public-site and TLS incidents at the next collection. A disabled check records a configuration change. To establish reachability after that, enable the check again and wait for a fresh observation.

Set the required values in the protected `.env`. Apply changes from the installation root with `python3 deploy.py validate`, `python3 deploy.py up`, then `python3 deploy.py check`. These switches control the collector and admin view on this installation.

| Variable | Default | Effect |
| --- | --- | --- |
| `HEALTH_PAGE` | `true` | Set to `false` to hide the admin route and links. The collector runs independently. |
| `HEALTH_PROBES` | `true` | Set to `false` to skip external Git, MITRE and public site checks. Inside-Docker checks and scheduled import work continue. |
| `HEALTH_SHARED_ROOT` | `false` | Set to `true` only if Docker, PostgreSQL and Airflow logs share the OS device. It adds labels, without measuring new filesystems. |
| `HEALTH_FREE_WARN_GIB` · `HEALTH_FREE_CRIT_GIB` | `10` · `5` | Absolute capacity thresholds in GiB. Keep critical at or below warning. Zero disables the corresponding absolute threshold. Percentage and inode checks remain. |
| `HEALTH_RAW_HOURS` | `24` | Keep minute samples for 1–168 hours. |
| `HEALTH_SUMMARY_DAYS` | `30` | Keep 15-minute summaries for 7–365 days. |
| `HEALTH_INCIDENT_DAYS` | `90` | Keep resolved incidents and related history for 1–365 days. |
| `HEALTH_BACKUP_HOURS` | `0` | Expected interval between successful backups, up to 8,760 hours. Zero disables alert evaluation. Setting this does not schedule a backup. |
| `HEALTH_EMAIL` | Empty | Single approved operations mailbox. Uses [deployment SMTP](installation.md#configuration-reference) with implicit TLS or required STARTTLS. |
| `HEALTH_SLACK` | Empty | Approved HTTPS incoming webhook on `hooks.slack.com`. Treat the URL as a secret. |
| `HEALTH_WEBHOOK` | Empty | Approved HTTPS destination accepting a JSON POST with a `text` field. Keep tokens out of shared configuration examples and logs. |

### Example for an operations mailbox

Assume a working deployment SMTP relay and a backup every 12 hours. The following example retains more per-minute history, warns below 25 GiB or 20% free and flags a backup gap of 24 hours. Replace the illustrative address with an authorized operations mailbox before enabling delivery.

```dotenv
HEALTH_RAW_HOURS=48
HEALTH_FREE_WARN_GIB=25
HEALTH_FREE_CRIT_GIB=10
HEALTH_BACKUP_HOURS=24
HEALTH_EMAIL=operations@example.org
```

For an independent public check from a second machine with a copy of the source tree, run this from `web/`. The command checks the HTTPS login and returns a nonzero exit on failure. It requires no application secrets.

```bash
PUBLIC_URL=https://cve.example.org python3 -m monitoring.watchdog public
```

## Audit logs

![Organization activity and filters](images/audit.png)

**Settings → Audit logs** opens `/settings/audit/` in the selected organization. The bundled Owner role has `org.audit_logs.view`. A staff account or a project management role alone does not grant this permission. A stale browser tab can receive a conflict after an organization switch. Reload and verify the organization before repeating any action.

### Investigate a change

1. Set **From** and **Through** to the incident dates in UTC. Both dates are inclusive. Select **Area** to narrow the results.
2. Enter a username, action code, object UUID or project UUID in **Actor, action code or record ID**. The search accepts up to 100 characters and matches substrings. Use a code such as `save_auto` if the displayed action label is too broad.
3. Select **Apply**. Read the newest events first, 40 per page. Expand the ID in **Record & changes** to see available full identifiers. Review the revision, provider, mode and counts where supplied.
4. Use **Reset** to clear filters. Widen the time interval before assuming an event is absent.
5. Choose **Export filtered CSV** to download the matching set across pages. If the result exceeds 10,000 rows, narrow the date range. The UTF-8 export includes event ID, UTC time, actor, user ID, area, event, object ID and details. Store it as internal evidence.

| Area | Useful search examples | Next record to inspect |
| --- | --- | --- |
| Selection · AI Manager | `save`, `prompt`, `rollback`, `start_drafts`, `stop_drafts` | Project selection and AI prompt version history |
| Channels | `save_channel`, `save_recipient`, `verify`, `confirm`, `rejected_code`, `unsubscribe` | Connection, approved recipient and verification status |
| Routing · Review | `save_rule`, `save_auto`, `pause_rule`, `approve`, `reject`, `regenerate` | Rule revision, reviewer and draft in Notifications |
| Delivery | `automatic_retry`, `retry`, `uncertain`, `resolve`, `failed` | Dispatch status and exact receipt in Notifications → History |
| Exports · Inventory | `pdf`, `xlsx`, `audit`, `apply`, `undo`, `triage` | Report parameters, inventory batch or finding history |
| Recovery · Audit policy | `requested`, `success`, `failed`, `goals`, `retention`, `pruned` | Job ID, duration, backup profile or changed retention |
| Access · Organization | Username or object ID | Membership history, token changes and organization records |

**Worked example.** An analyst reports an unexpected weekly digest. Start with **Routing** and the project ID. Find the latest automation revision before the send time. Review **Channels** for recipient changes and **Review** for draft approvals. Compare **Delivery** with the corresponding **Notifications → History** entry. If there is no matching dispatch, check legacy project automations. A journal entry for approval alone does not establish mailbox receipt.

The existing organization history view at `/org/<organization>/audit-logs` supports user, resource, action and date filtering, with 50 rows per page. Use it for native organization resources. System health incident acknowledgments belong to the separate incident history.

### Retention and sensitive data

Open **Change retention period**, select 30, 90, 180, 365 or 730 days, confirm the effect and choose **Save policy**. The default is 365 days. Preserve any records under investigation before shortening the period. Cleanup permanently removes expired operations records in batches of up to 5,000 per organization at notification worker startup and approximately daily thereafter. The current retention policy and recovery targets are preserved.

New operations events use selected IDs, counts, versions and action codes. They omit raw form submissions, credentials, recipient addresses, prompt bodies, provider responses and mail content. Existing organization records and historic backups follow their own controls. An expired journal entry can disappear while its backup still exists. Keep independent evidence for compliance or investigations that require immutable records.

## Backup and recovery

![Backup schedule, restore drills and recovery history](images/recovery.png)

**Settings → Backup & recovery** opens `/settings/recovery/`. The selected organization owns its requests, settings and visible history. **The archive captures the whole installation, including other organizations.** Coordinate one schedule through a designated organization. The web page cannot download archives, access the vault key or overwrite the live database.

### Connect the host

Follow [Install the host agent](../RECOVERY.md#install-the-host-agent) on the trusted Linux Docker host after the first sync, organization setup and first health sample. It uses Python, GnuPG and systemd. The shipped service assumes `/opt/opencve`. Adapt both paths in the service if your installation is elsewhere.

The initial setup creates `/etc/opencve-recovery/vault.key` and the `/var/lib/opencve-recovery` vault. Escrow a protected copy of the original key separately from the encrypted archives. Keep the checkout and units under trusted operator control. The timer checks for requests roughly once a minute. It does not enable scheduled backups automatically.

```bash
sudo systemctl is-active opencve-recovery.timer
sudo systemctl show opencve-recovery.service -p Result -p ExecMainStatus
sudo journalctl -u opencve-recovery.service -n 20 --no-pager
```

**Backup host** becomes **Connected** on a recent heartbeat and **Offline** after five minutes without a new one. Check the service log before resubmitting a long-running job. The host processes one task at a time. Waiting requests expire after 30 minutes and abandoned running jobs after 12 hours when the agent next checks the queue. An operator who loses the required access can no longer authorize future scheduled work.

### Create an archive and verify it

| Choice | What is included | Recovery dependency |
| --- | --- | --- |
| **Back up now** · Core | PostgreSQL, protected configuration and application keys, health database, optional AI CA, five Git revisions and an encrypted checksum manifest | Preserve a matching release and the repositories or snapshots containing those commits. |
| **Include feed files** · Full | Core plus all five local feed directories | The host operator must explicitly enable `poll --full` and reserve space for capture and verification. |

1. Read **Configuration checks** and resolve relevant warnings. Schedule capture in a quiet period. Configuration or feed revisions changing during capture can cause a failed job.
2. Confirm site-wide scope and choose the appropriate button. Use **Refresh status** to see the result. **Cancel request** is available only while waiting for the host.
3. Check **Backup and recovery history** for **Completed**, the job ID, size, time and stage. The page shows the 60 most recent job events. Inspect **Audit logs → Recovery** for prior activity.
4. Under **Test recovery**, authorize the isolated restore and choose **Verify latest backup**. The agent checks the manifest, hashes, configuration, local key formats, health database and feed evidence. A Core test confirms the saved commits exist. A Full test extracts the feed archive into a disposable container.
5. PostgreSQL restores into a temporary network-disabled container. The drill checks expected tables, schema history, organization data and the ability to decrypt saved AI and notification credentials when present. No delivery or AI worker runs against the restored data. Check **Latest backup test** for elapsed time and target compliance.
6. Verify again after creating a newer archive. **Unverified** can indicate that the last passing test refers to a previous backup. Copy completed archives off-host and maintain independent retention. The agent never deletes completed archives.

The preflight requires more than twice the database size plus twice the included feed size and 1 GiB free in the vault for capture. Verification checks for more than three times the database size plus the included feed size and 1 GiB in its scratch filesystem check. Confirm actual Docker data-root capacity separately if the host uses custom storage. Reserve additional working space.

### Restore the Matrix sender

Backups contain the sender's encrypted tokens and `MATRIX_SECRET_KEY`, but not the `matrix-state` volume. This is deliberate. Using an old copy of the session could encrypt two messages with the same keys. After a restore, a move to another host or a rollback of the database, the connection pauses and sends nothing.

1. Make sure that the old `matrix-worker` is stopped. Ask the Matrix administrator to sign out the old session.
2. Ask for a new session for the same account. In **Notifications → Channels**, choose **Edit or replace secret** and save the new token.
3. Check the connection, confirm the new session in Element, then approve and verify every room again.
4. Reconcile messages that were **Sending** or **Uncertain** at the time of the backup. Nightwatch does not repeat them.

### Schedule and targets

Expand **Schedule & targets**. Choose the settings, confirm and click **Save settings**.

| Control | Options | Default |
| --- | --- | --- |
| Maximum backup age | 1, 3, 6, 12, 24, 48, 72 or 168 hours | 24 hours |
| Recovery time target | 15, 30, 60, 120, 240, 480 or 1,440 minutes | 60 minutes |
| Automatic backups | Off or every 6, 12, 24 or 168 hours | Off |
| Scope | Core or Full when allowed by the host | Core |

For example, set **Every 12 hours**, **Maximum backup age 24 hours**, **Recovery time target 60 minutes** and **Core** if you also preserve matching feed snapshots. A newly enabled schedule can start on the next eligible host poll. The interval is based on the latest backup request. Watch for failures rather than assuming a failed request retries immediately. The maximum-age indicator uses the last successful backup.

Set `HEALTH_BACKUP_HOURS` separately to monitor successful backup evidence. The built-in host agent records evidence after successful capture or verification. For an independent backup system, run the matching command only after that external job succeeds.

```bash
docker compose exec -T health-monitor python -m monitoring.runner backup
docker compose exec -T health-monitor python -m monitoring.runner restore
```

These commands record timestamps only. They neither create an archive nor restore one. The local drill measures isolated restore duration. Rehearse a full host replacement separately, including archive transfer, service startup, message reconciliation and cutover. See [Rehearse a host loss](../RECOVERY.md#rehearse-a-host-loss).

### Troubleshoot readiness and failed jobs

| Indicator | What to check |
| --- | --- |
| Public URL, HTTPS or TLS review | Confirm HTTPS, correct DNS from Docker and certificate validity. A local HTTP preview or disabled external probes can explain this result. |
| Collector, Redis, Airflow or sources review | Check **System health**. Readiness uses a snapshot under four minutes old. It evaluates the [Airflow API, scheduler, DAG processor and worker](#check-airflow-health) individually. Check all six sources, even when the threshold of five healthy sources is met. |
| AI key or notification key review | Restore the correct installation keys and verify credential readability. Never paste secrets into the journal or tickets. |
| SMTP sender review | Requires a current available SMTP connection with a From address and a verified, enabled recipient. An unconfigured mail deployment normally shows **Review** here. |
| Notification worker review | Check its heartbeat, worker logs and database access. |
| Matrix sender review | Appears only when an Element connection exists. Check `matrix-worker` and confirm the sender session in Element. |
| Failed at space, configuration or feeds | Verify free storage, protected files, Compose validity and all five Git revisions. Avoid configuration changes during capture. |
| Failed at integrity, restore or validation | Preserve the failed set and logs. Check for missing files, matching key, local images, database compatibility and scratch storage. Keep the previous verified archive until a new drill passes. |

## Operating checklist

- **Each shift** — Confirm sample age, last successful import interval, active incidents, queue age, notification issues and backup age. Investigate stale data before reporting a quiet day.
- **After configuration changes** — Verify the intended organization, audit trail and affected service. Use one controlled recipient for any authorized delivery test.
- **Weekly** — Inspect the CWE import, storage trend, certificate lifetime, scheduled jobs and backup history. Check that copied archives and separate keys are accessible to authorized recovery staff.
- **Before a release** — Rehearse recovery, record current image versions and review pending deliveries. Follow [Safe upgrade and rollback](installation.md#safe-upgrade-and-rollback).

[Collector implementation](../web/monitoring/runner.py) · [Health UI](../web/monitoring/views.py) · [Audit journal](../web/dashboards/governance/audit.py) · [Recovery host](../recovery.py) · [Workflow graph](../scheduler/dags/opencve_dag.py)

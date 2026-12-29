# Nightwatch security upgrade

## Nightwatch 1.1.0

This release upgrades the bundled scheduler from Airflow 2.10.4 to [Apache Airflow 3.4.1](https://airflow.apache.org/docs/apache-airflow/3.4.1/release_notes.html). It changes the Airflow metadata schema, worker communication and workflow processing. Follow the [upgrade and rollback checklist](docs/installation.md#safe-upgrade-and-rollback) and [Apache's migration guidance](https://airflow.apache.org/docs/apache-airflow/3.4.1/installation/upgrading_to_airflow3.html).

- **Rehearse the database change.** Test on an isolated copy with external delivery blocked. During cutover, drain active tasks and stop all old services before taking the final snapshot. Keep Airflow 2 and Airflow 3 off each other's queues and databases. Roll back with the original database, configuration, source and images.
- **Preserve secrets.** Keep the original `.env` and `FERNET_KEY`. From the new checkout run `python3 deploy.py airflow-key` before `python3 deploy.py validate` to append the missing `AIRFLOW_JWT_SECRET`. Back up the revised file. Treat this signing secret like an administrator credential.
- **Restrict API access.** The `airflow-webserver` service runs the API server for the private UI and worker execution. Keep its published port on loopback. Keep the existing FAB account and verify operator access after migration.
- **Check the new processor.** Confirm [Airflow API, DAG processor, scheduler and worker health](docs/operations.md#check-airflow-health) and inspect the next scheduled import. Review any catch-up work before restoring delivery.
- **Authorize automation separately.** Existing rules keep their review settings. [Automatic AI email](docs/notifications.md#automatic-ai-email) requires explicit enrollment for an approved project and SMTP recipient. Use a controlled mailbox for the first authorized delivery.

## Nightwatch 1.0.1

This patch retains OpenCVE 3.1.0 as its base. Schedule a maintenance window for container replacement and the database migration. Use the [upgrade and rollback checklist](docs/installation.md#safe-upgrade-and-rollback) with the original Compose project name, volumes and secrets.

- **Reporting** now uses a dedicated worker and encrypted, short-lived PostgreSQL results. `web-init` applies `dashboards.0011_report_job`. Confirm that `docker compose ps report-worker` shows a healthy worker, then generate one small [report](docs/reports.md#wait-for-a-report) and both exports. Access is checked again for each download.
- **API reference** requires an active signed-in session for `/api/v2/docs/` and `/api/v2/schema/`. Anonymous requests and organization tokens alone receive HTTP 403. Purge old proxy copies of these pages. Update schema download procedures and retain scoped organization tokens for [API data requests](docs/api.md#where-to-connect).
- **PostgreSQL, Redis and Nginx** use read-only root filesystems, restricted capabilities, privilege escalation prevention and [resource ceilings](docs/installation.md#network-and-workload-settings). Check service health and memory during the first import after upgrade.
- **Optional recovery agent** retains host-level Docker access as root. If already installed, preserve the existing vault, key, paths and coverage options. [Reinstall the hardened systemd unit and reload systemd](RECOVERY.md#host-permissions-and-upgrades) after active jobs finish. Compose cannot update a host unit.
- **Build verification** compares the [web source fingerprint](docs/operations.md#verify-the-installed-web-build) from a reviewed release or approved local overlay with the running image and System health. Record the ZIP checksum and deployed image ID separately.

## Before an upgrade

1. Record the current release, images and Compose project. Verify an [isolated restore](docs/operations.md#backup-and-recovery). Store backups and key material securely.
2. Follow the [cutover sequence](docs/installation.md#switch-the-existing-installation) with existing volumes and configuration. On a populated system, `deploy.py install` and `deploy.py sync` can unpause workflows and restart authorized deliveries.
3. Migration `projects.0013` normalizes supported legacy condition shapes to an OR of AND groups. It does not undo that rewrite on downgrade. Review custom automations and schedule settings before enabling them. To recover the original records, use the pre-upgrade backup.
4. Review the active organization tokens and choose the narrowest scopes for each integration. New UI tokens require explicit scopes. Existing empty scope lists retain the original all-scopes behavior within their access mode. The API only manages ordinary members. Use the authorized organization interface for privileged role changes.
5. Check pending email destinations. New and changed addresses require confirmation. Notifications with pending confirmations are skipped at delivery. Audit records omit new notification configuration values. Protect and review historic logs and backups separately.

## Proxy and runtime

- Terminate HTTPS at the trusted host proxy. Redirect public HTTP to HTTPS there. Overwrite the forwarded scheme and append or replace the final client address using the real peer. Preserve the Host header. Keep both published ports bound to loopback.
- Set `TRUSTED_PROXY_IP` in the protected environment to the **single IP** that Nginx sees for that proxy. With a host proxy and Docker bridge this may be the Docker gateway. Verify it from the deployment topology. Recheck after network changes. By default only 127.0.0.1 is trusted. Without a trusted forwarding peer, clients may share a rate limit.
- Login submissions, overview reads, analytics and API requests have separate limits. Excess requests return HTTP 429. Overview refresh contention returns 503 with a short retry interval. Clients should back off.
- HTTPS enables one year of HSTS for this hostname. Subdomain coverage and preload are intentionally excluded. The app allows local scripts and response-specific nonces. Legacy CSS still uses inline styles. Templates must never copy the nonce onto user-provided HTML.
- The web and Airflow processes use a read-only root, dedicated writable paths and no added Linux capabilities. The per-container memory ceilings default to 2 GiB and 4 GiB. Adjust `WEB_MEMORY_LIMIT` and `AIRFLOW_MEMORY_LIMIT` after measuring the import workload.

## Verification

Run the following checks from the checkout. The Django tests require an isolated PostgreSQL instance and a database user with permission to create a test database. Set the test environment variables for Django locally. Do not point the suite at production.

```sh
python3 -m unittest discover -s tests
(cd web && python manage.py test projects.test_security projects.test_api_docs dashboards.test_operations dashboards.test_console dashboards.test_reporting dashboards.test_report_queue dashboards.test_auto_smtp monitoring.test_build_identity monitoring.test_airflow)
docker compose run --rm --no-deps -T airflow-scheduler python - < tests/verify_scheduler_security.py
```

The scheduler checks simulate provider calls. To include read-only SQL checks against a running disposable stack with migrations applied, use the following command.

```sh
docker compose exec -T -e NIGHTWATCH_TEST_SCHEDULER_DB=1 airflow-scheduler python - < tests/verify_scheduler_security.py
```

The Django suite also executes the scheduler SQL against temporary tables when run from the source checkout. Verify login, overview, Statistics, project reviews, local API documentation, monitoring and scheduled imports after deployment.

## Credential handling and operator recovery

Use a second authorized channel to confirm an account recovery request. Record the ticket and identity check. An administrator can set the new password interactively using `docker compose exec webserver python manage.py changepassword USERNAME`. Have the user sign in and confirm MFA. Keep passwords out of command arguments, chat and tickets. Password-reset emails remain disabled.

For suspected exposure, review membership and token changes, verify privileged accounts, issue replacement integration tokens through a private channel, test each client and revoke superseded tokens. Review notification destinations, stored secrets and prior logs. Restrict access to any historic backups. Define alerts in the organization's log system for privileged membership changes, token creation, gaps in log delivery and sustained rate limiting.

## Upstream attribution

The fixes adapt [OpenCVE changes after v3.1.0](https://github.com/opencve/opencve/compare/ac23bab...b3590cb) to this release, including changes to AI summaries, automation validation and rendering, project names, membership roles, notification validation, tracker scope and token binding. The package keeps the custom dashboards, project structure and deployment workflow.

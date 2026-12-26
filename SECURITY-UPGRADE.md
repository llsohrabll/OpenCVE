# Security upgrade for the OpenCVE 3.1.0 package

## Before an upgrade

1. Save the current release and image IDs. Back up the private environment file, database and repositories as described in the [installation guide](README.md#operations). Keep backups encrypted or restricted to the operator.
2. Allow running workflows to finish. Test on a database copy first. Rebuild both application images with `python3 deploy.py build`. Apply the update with `python3 deploy.py up`, then run `python3 deploy.py check`. Keep the Compose project and data volumes unchanged.
3. Migration `projects.0013` normalizes supported legacy condition shapes to an OR of AND groups. It does not undo that rewrite on downgrade. Review custom automations and schedule settings before enabling them. To recover the original records, use the pre-upgrade backup.
4. Review the active organization tokens and choose the narrowest scopes for each integration. New UI tokens require explicit scopes. Existing empty scope lists retain the original all-scopes behavior within their access mode. The API only manages ordinary members. Use the authorized organization interface for privileged role changes.
5. Check pending email destinations. New and changed addresses require confirmation. Notifications with pending confirmations are skipped at delivery. Audit records omit new notification configuration values. Protect and review historic logs and backups separately.

## Proxy and runtime

- Terminate HTTPS at the trusted host proxy. Redirect public HTTP to HTTPS there. Overwrite the forwarded scheme and append or replace the final client address using the real peer. Preserve the Host header. Keep both published ports bound to loopback.
- Set `TRUSTED_PROXY_IP` in the protected environment to the **single IP** that Nginx sees for that proxy. With a host proxy and Docker bridge this may be the Docker gateway. Verify it from the deployment topology. Recheck after network changes. By default only 127.0.0.1 is trusted. Without a trusted forwarding peer, clients may share a rate limit.
- Login submissions, overview reads and API requests have separate limits. Excess requests return HTTP 429. Overview refresh contention returns 503 with a short retry interval. Clients should back off.
- HTTPS enables one year of HSTS for this hostname. Subdomain coverage and preload are intentionally excluded. The app allows local scripts and response-specific nonces. Legacy CSS still uses inline styles. Templates must never copy the nonce onto user-provided HTML.
- The scheduler UI is for operators on loopback only. Never publish it through the public proxy. The web and Airflow processes use a read-only root, dedicated writable paths and no added Linux capabilities. The per-container memory ceilings default to 2 GiB and 4 GiB. Adjust `WEB_MEMORY_LIMIT` and `AIRFLOW_MEMORY_LIMIT` after measuring the import workload.
- Plan a separate Airflow 3 migration. [Airflow 2 has reached end of life](https://airflow.apache.org/docs/apache-airflow/stable/installation/supported-versions.html). The current package retains Airflow 2.10.4 with refreshed compatible dependencies. Rehearse database and DAG migration, worker changes, access control, monitoring, notification delivery and rollback on a full-size test host before switching production.

## Verification

Run the following checks from the checkout. The Django tests require an isolated PostgreSQL instance and a database user with permission to create a test database. Set the test environment variables for Django locally. Do not point the suite at production.

```sh
python3 -m unittest discover -s tests
(cd web && python manage.py test projects.test_security dashboards.test_operations dashboards.test_console)
docker compose run --rm --no-deps -T airflow-scheduler python - < tests/verify_scheduler_security.py
```

The scheduler checks use fake delivery and database objects. The Django suite also executes the scheduler SQL against temporary tables when run from the source checkout. Verify login, overview, Statistics, project reviews, local API documentation, monitoring and scheduled imports after deployment.

## Credential handling and operator recovery

Use a second authorized channel to confirm an account recovery request. Record the ticket and identity check. An administrator can set the new password interactively using `docker compose exec webserver python manage.py changepassword USERNAME`. Have the user sign in and confirm MFA. Keep passwords out of command arguments, chat and tickets. Password-reset emails remain disabled.

For suspected exposure, review membership and token changes, verify privileged accounts, issue replacement integration tokens through a private channel, test each client and revoke superseded tokens. Review notification destinations, stored secrets and prior logs. Restrict access to any historic backups. Define alerts in the organization's log system for privileged membership changes, token creation, gaps in log delivery and sustained rate limiting.

## Upstream attribution

The fixes adapt [OpenCVE changes after v3.1.0](https://github.com/opencve/opencve/compare/ac23bab...b3590cb) to this release, including changes to AI summaries, automation validation and rendering, project names, membership roles, notification validation, tracker scope and token binding. The package keeps the custom dashboards, project structure and deployment workflow.

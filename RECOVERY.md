# Backup, recovery and audit logs

The two pages are under **Settings**. This update reuses the existing audit and monitoring stores. There are no new schema migrations. Upgrade the web application and notification worker together. The recovery agent runs separately on a trusted Linux Docker host.

## Backup & recovery

Visit `/settings/recovery/` as an active staff superuser who is an owner or administrator of the selected organization. **Every backup covers the entire installation**, including other organizations. Each organization sees its own jobs, targets and history. Coordinate schedules through one organization. The web service cannot download archives, access the vault key, run arbitrary commands or replace live data through this feature.

### Install the host agent

Use the packaged Docker Compose stack with a running webserver, PostgreSQL, the populated health database and all five synchronized feed repositories. Install Python 3.10+, GnuPG 2.2+, Docker Compose v2 and systemd. The example uses a root-controlled checkout in `/opt/opencve`. The host process has Docker authority. Limit write access to this checkout, Compose files, systemd units and environment to trusted operators. Do not mount the Docker socket or vault in the application.

1. Run the existing deployment checks. Adjust both absolute checkout paths in `docker/opencve-recovery.service` if installed elsewhere. The service uses a private temporary directory and cannot use a checkout under a home directory.
2. On the host, initialize the protected vault and key once. If recovering an existing vault, restore its **original** key first.

```bash
cd /opt/opencve
sudo python3 deploy.py check
sudo python3 -I recovery.py init
sudo install -m 0644 docker/opencve-recovery.service docker/opencve-recovery.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now opencve-recovery.timer
sudo systemctl start opencve-recovery.service
sudo systemctl show opencve-recovery.service -p Result -p ExecMainStatus
```

3. Escrow a protected copy of `/etc/opencve-recovery/vault.key` separately from the archives. Restrict its file to root, mode 0600. Both directories should be mode 0700. Losing the key makes the archives unusable. Never commit it, paste it into a ticket or store it with the copied vault.
4. Open **Backup & recovery**. Refresh until **Connected** appears. The timer checks for work roughly once per minute. Automatic backups start off. For trouble, check `sudo journalctl -u opencve-recovery.service -n 20`, storage, the health volume and the status of the web and database services.

### Host permissions and upgrades

The supplied unit explicitly uses `User=root` and `Group=root`. The agent checks that its effective user owns the vault and key, reads the protected application configuration, and controls the local Docker daemon to run backups and isolated restore checks. A service user with unrestricted Docker socket access would still have host-level authority. [Docker documents this privilege](https://docs.docker.com/engine/install/linux-postinstall/). Keep the agent on the trusted Docker host. If policy requires separation of duties, leave the timer disabled until a restricted Docker broker and separate key custody are available.

The unit selects `unix:///var/run/docker.sock` and restricts new sockets to Unix domain sockets. It uses private devices and temporary files, blocks namespace creation and selected privileged system calls, and protects kernel settings and control groups. Only the vault is writable on the ordinary persistent filesystem. These restrictions apply to the agent process. The Docker daemon operates outside the unit and still has its own privileges. See [systemd execution controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).

To upgrade an existing agent, wait for the current capture or drill to finish. Review the installed paths and any `--full` setting. Reapply the intended values to the new unit, run the following from the checkout, and check its result before enabling scheduled work. Keep the existing key and archive directory. A missing success heartbeat calls for checking the journal and the local Docker socket first.

```bash
sudo systemd-analyze verify docker/opencve-recovery.service
sudo install -m 0644 docker/opencve-recovery.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start opencve-recovery.service
sudo systemctl show opencve-recovery.service -p User -p Group -p Result -p ExecMainStatus
```

### Choose coverage and test recovery

| Profile | Included | Dependencies during recovery |
| --- | --- | --- |
| Core | PostgreSQL custom dump, protected `.env` with application keys, `compose.yaml`, `VERSION`, optional AI CA file, health database, five feed revisions and an encrypted checksum manifest | Keep a matching release and the five Git repositories or separate snapshots containing the recorded commits. |
| Full | Everything in Core plus the five local feed directories | Supply ample disk capacity for both the encrypted archives and scratch restores. Preserve any external dependencies of partial or shared Git clones separately. |

To allow full backups, append `--full` after `poll` in the installed service's `ExecStart`, reload systemd and start the service again. The option makes the profile available in Settings. It does not activate a schedule. Capture backups during a quiet feed window. Changed revisions or configuration during capture can cause a failed job. For a strict cross-service recovery point, quiesce application writes and feed updates separately and retain a consistent platform snapshot.

1. Confirm the scope, choose **Back up now** and refresh for the result. The host writes encrypted GnuPG AES-256 files to `/var/lib/opencve-recovery/<job-id>/`. Only completed sets are published to the job directory. Cancel a waiting request before the host claims it if needed.
2. Confirm **Verify latest backup**. The host checks file hashes against the decrypted manifest, configuration, key formats, any archived AI CA and SQLite integrity. A Core test confirms the pinned feed commits exist locally. A Full test extracts the feed archive into a disposable container and compares revisions.
3. PostgreSQL restores into a new network-disabled container with no live database mount. The agent checks expected tables, schema history and organization data. It tests the recovered AI and notification keys against stored encrypted credentials when present. No AI, mail or scheduler process runs against the recovered data. The agent removes the temporary database after the test. Review the latest result and the job ID in **Audit logs**. Success records backup or restore evidence in **System health**.
4. Set the maximum acceptable age of the last successful backup and the target restore duration in **Schedule & targets**. Initial targets are 24 hours and 60 minutes. Match the schedule to the required recovery point and allow for failures. An interval greater than the age target will leave gaps. If a scheduled operator loses admin access, have another authorized operator save the schedule. Recheck the latest backup after each change.

A local drill measures the isolated restore. A complete outage also requires a replacement host, archive transfer, service startup and validation. Copy completed archives off the Docker host to restricted, versioned storage. Keep an independent record of the application commit, image versions, backup IDs and key custody. Define retention and capacity alerts for those files. The agent never rotates or deletes completed archives. The audit retention control only changes journal history.

### Rehearse a host loss

1. Build a separate environment with the matching release and Docker images. Block external traffic and leave all scheduler, AI, notification and sync workers stopped. Use empty volumes with no production mounts. Retrieve an archive and its separately held key through the approved recovery process.
2. Decrypt the manifest with GnuPG using the key file, compare the encrypted file hashes and check the recorded job ID. Use a protected staging directory on encrypted storage. Restore the configuration bundle there, preserve the original keys, review paths and validate Compose with `docker compose config --quiet`. Never print the decrypted environment.
3. Restore the database dump using `pg_restore --exit-on-error --no-owner --no-acl` against a fresh empty PostgreSQL database owned by the application user. Restore the health SQLite file and feed snapshot into the isolated volumes. Confirm repository revisions against the manifest. For Core, supply the matching repositories separately.
4. Check schema history, organization and project counts, the latest CVEs, saved policy settings and key readability. Start the isolated web service with outbound access blocked. Check sign-in, permissions, the dashboard and audit history. Record end-to-end recovery time and the gap between the last recovered record and the simulated outage.
5. Before any real cutover, reconcile interrupted jobs and uncertain deliveries, verify DNS and certificates and approve each external integration. Keep the old installation isolated so two sets of workers cannot send duplicate notifications. Close the drill by disposing of cleartext working copies under your company's data policy.

## Audit logs

Open `/settings/audit/` with the organization's existing audit permission. Filter by area, actor, action code, object ID and inclusive UTC dates. Expand a record for details. **Export filtered CSV** accepts up to 10,000 rows per request. Use narrower time windows for larger exports and protect the file as internal data.

The page combines available membership and organization history with new events for selection, AI settings and prompt versions, connections, recipients, routing, approvals, delivery issues and retries, exports, inventory and recovery. New events use action labels, IDs, revisions and counts. They omit raw form fields, keys, prompts, addresses, message bodies and provider responses. Changes made before instrumentation have only the previously available history. The database journal is mutable by database administrators. Preserve required evidence independently.

To investigate a delivery, find the project or record ID, narrow the date range, compare the rule change with approvals and retries and use Notifications → History to confirm the final receipt. Review access changes in the same time range. Check organization membership before sharing an export.

With the built-in roles, the organization owner can confirm a retention period of 30, 90, 180, 365 or 730 days. The default is 365. The notification worker removes up to 5,000 expired operations entries per organization per cleanup, at startup and roughly daily. The latest policy and recovery settings are preserved. Built-in organization records keep their existing retention policy. Export any evidence on legal hold before shortening the period. Expiring old recovery records can remove those jobs from the page even when the host still has the files.

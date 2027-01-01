# Verification record and operator checks

[Handbook](README.md) · [Install](installation.md) · [System health](operations.md) · [Route directory](routes.md)

This record covers Nightwatch 1.1.0 and the earlier 1.0.1 baseline. The release checks use synthetic data, an isolated PostgreSQL instance and disposable Docker runners. A passing test describes a specific environment and action. Repeat the checks that depend on local credentials, organization policy or network access before rollout.

## Review results

| Area | Observed result | Boundary |
| --- | --- | --- |
| Package | 29 tests passed, including configuration generation, Compose checks, mail assets, recovery and the viewer version | Local package tests and a Compose binary. The Docker workflow builds both images independently. |
| Web application | 156 tests passed against an isolated PostgreSQL test database. Django system checks passed. | Application fixtures, fake providers and isolated test data. |
| Scheduler | Seven tests passed inside the Airflow 3.4.1 container, covering schedule intervals, PostgreSQL bindings, SMTP, the model adapter, severity conditions and project-bound actions. | Read-only database queries, simulated delivery and model calls. |
| Automatic email | Checked the preset, two matching severities, an excluded Medium record, overlapping KEV events and withheld or canceled deliveries. A capture-only SMTP receiver accepted a Persian multipart message over STARTTLS without authentication. | The model used a simulated response. The temporary receiver used a local test certificate, a loopback address and an ephemeral port. No external delivery. |
| Private workflow | Verified temporary operator login, onboarding, starter subscriptions, organization and project checks, staff permissions, incident actions, history and stale data. | Disposable database. The test confirmed rollback. |
| Page and API survey | 155 local HTTP checks produced 105 completed responses, two queued reports, two expected queue limits and 46 redirects. Both limited requests succeeded on retry after the worker cleared the queue. Eight scoped API reads covered CVEs, vendors, vendor products, weaknesses, organizations, projects and subscriptions. | Requests with synthetic accounts. The [281 registered route patterns](routes.md) include internal and framework actions. The directory lists patterns. Several actions can share one path, and the survey exercised a subset. |
| Browser | 57 desktop and 11 narrow page visits in headless Chrome. No severe console errors or page-level horizontal overflow in the final pass. Theme persisted after reload. Statistics created 13 chart instances. Plain JSON and nested provider data toggled correctly. | Widths of 1418 and 512 CSS pixels. Other browsers, real phone keyboards, screen readers and narrower screens need separate coverage. |
| Inventory | Parsed and validated two CSV rows, two CycloneDX components and one SPDX package using the application's import and normalization functions. | Samples stayed outside live inventory. |
| Upgrade from 1.0.1 | Started the published 1.0.1 source with Airflow 2.10.4. Migrated the existing volumes to 3.4.1 and retrieved a previously stored Airflow variable. Verified the operator login, five workflows, collector, scheduler and DAG processor. | Disposable Linux x86-64 runner with an empty catalog. Rehearse on a copy of your own database to measure downtime. |
| Clean Docker installation | Checked web and proxy responses, web source fingerprint, database schema, Redis connections, operator login, five registered workflows and collector status. | Disposable Linux x86-64 runner. The same dependency lock resolved for Linux ARM64, which needs its own runtime checks. |
| Hourly CVE import | [Seeded five local Git repositories](../tests/verify_airflow_install.py) with one initial CVE and one subsequent publication. The scheduled Airflow run fetched the second CVE, recorded its change, updated statistics and cached subscription matches in Redis. | Synthetic test data. Full public feed downloads, the external weakness feed and production-scale throughput need separate testing. |

The browser examples use training records. Counts in screenshots do not describe the number of CVEs in a production feed. No email, Telegram, Bale or AI requests were sent to external providers for these tests. A saved connection or successful worker heartbeat cannot establish that the intended person received a message.

## What changed during the review

| Reproduction | Expected result after the fix | Evidence |
| --- | --- | --- |
| Request a report and change the visible rows while it builds | One job prepares the snapshot. The browser loads the completed report automatically. PDF and workbook exports reuse the same data. The queue checks size, expiration, membership and project access. | [Queue regressions](../web/dashboards/test_report_queue.py) |
| Sign out and open the interactive API reference or schema | Both return HTTP 403. An active session can open the reference. Data endpoints still require a scoped token. | [API reference checks](../web/projects/test_api_docs.py) |
| Recreate PostgreSQL and Redis on a disposable runner | The database answers a query and a saved Redis JSON record survives recreation. Nginx accepts its configuration and systemd validates the recovery unit. | [Container settings](../tests/test_infra_hardening.py) |
| Compare the web image with the source tree | The image fingerprint matches the release. System health only exposes it to authorized administrators. | [Build checks](../tests/test_build_identity.py) · [Access checks](../web/monitoring/test_build_identity.py) |
| Select the High and Critical preset, then preview and explicitly authorize one verified SMTP recipient | Only eligible severity bands request summaries. The worker checks the latest policy and evidence before delivery. A failed model call, withheld draft, changed prompt, paused rule or revoked permission blocks automatic sending. | [Automatic email tests](../web/dashboards/test_auto_smtp.py) |
| Withdraw a publisher's fix after an AI email is approved or queued | The reviewed email is held and returns to **Review**. The automatic email goes out without the withdrawn fix. Each KB link stays on its own Windows release. | [Official fix tests](../web/dashboards/test_official_links.py) |
| Confirm a fix in a vendor feed 29, 30 and 31 days after an accepted alert, without changing the CVE record | A rule with follow-ups sends one message at 29 days and at exactly 30 days. At 31 days the decision stays on the dashboard with its reason. First imports, repeated documents, an unknown receipt and revoked access send nothing. | [Follow-up tests](../web/dashboards/test_followups.py) |
| Run rules saved by version 1.1.0 with and without new publisher fixes | Messages, schedules and decisions are identical. A waiting item still expires after 29 days. | [Existing rule tests](../web/dashboards/test_legacy_routes.py) |
| Send one High or Critical event to an email, Telegram and Bale recipient through stable alerts | One model check, three separate receipts and no repeat. A missing, extra or wrong fact withholds the message. A rate limit, an unknown receipt or a revoked permission affects only that recipient. | [Stable alert tests](../web/dashboards/test_stable_alerts.py) |
| Send alerts to an encrypted room on a simulated homeserver and read them as another person | The approved person reads the exact text. An unverified session, an outsider and the homeserver cannot. A new member, identity, rule or bridge holds the message. A lost answer is never repeated, and a restored or copied session sends nothing. | [Matrix sender tests](../web/dashboards/test_matrix_sender.py) · [Element page tests](../web/dashboards/test_matrix.py) |
| Compare two simulated models on 24 fictional examples, three times each | 144 results and 576 layout comparisons match the approved text. One model with three differences cannot be adopted. The reference alert and correction match the approved plan. The only addition is an invisible mark that keeps versions such as 4.2.7-3 in the right order. | [Stable wording tests](../web/dashboards/test_stable_language.py) |
| Build AI, factual, fallback and reviewed messages after the stable alert change | All 60 recorded messages are identical to those of the previous version. | [Existing message tests](../web/dashboards/test_legacy_messages.py) |
| Open **All**, **KEV** and **High severity** on the public feed with several, one or no recorded products | Each row shows the vendor and product beside a separate summary. Missing values read **Unknown** or **Summary unavailable**. | [Feed tests](../web/dashboards/test_console.py) |
| Check Airflow through System health | The collector distinguishes a healthy API from a failed scheduler or DAG processor. It excludes superseded attempts from current status. | [Airflow 3 checks](../web/monitoring/test_airflow.py) |
| Open the public home, feed and bare CVE address as a guest | The chart defaults to 24 hourly intervals. Workspace and Ecosystems remain in the sidebar. The comparison, ecosystem and vendor charts remain on the page. A custom range resets to 24 hours with its filters intact. | [Feed regressions](../web/dashboards/tests.py) |
| Start with no completed statistics import, or only some score series | Statistics displays its preparation state. Once all required series exist, charts load. | [Statistics regression](../web/cves/test_statistics.py) |
| Sample a workflow before Airflow registers it | Workflow unavailable appears and the collector can continue checking the other services. | [Collector regression](../web/monitoring/tests.py) |
| Turn off public probes with existing open public and TLS incidents in a test history | The collector records disabled checks and retires the old incidents. | [Collector regression](../web/monitoring/tests.py) |
| Open provider JSON on a CVE under the site's content security policy | Show and hide the source, collapse nested fields and retain literal provider text. The asset URL includes a content version. | [Viewer browser check](../tests/json_viewer.html) · [Package check](../tests/test_json_viewer.py) |

An existing scheduler stopped reporting timely heartbeats. After checking for active work, the operator restarted only the scheduler. Fresh heartbeats and a later successful scheduled import confirmed recovery. The root cause was not established. Review the [incident checklist](operations.md#incidents) if this recurs.

## Acceptance checks for your installation

Use dedicated test destinations and an organization with fictional or approved records. Record the time in UTC, role, project, input, expected result and actual result. Remove personal data and access credentials before attaching screenshots to a ticket.

| Scenario | Action | Evidence to keep |
| --- | --- | --- |
| Clean install | On an isolated host, follow [installation](installation.md) through the first successful import. Restart and check again. | Image build outcome, service health, latest successful import and retained project data. |
| Account boundary | Compare a guest, ordinary team member, project manager, organization owner and site operator. Sign in, test MFA with a recovery method and sign out. | Allowed pages and denied actions by role. Keep recovery codes private. |
| Feed and research | Set a custom window, select an ecosystem and open one CVE. Review versions, timeline, metrics and provider JSON. Compare a saved query with its CSV export. | Query, cutoff, time basis, CVE identifier and visible result count. |
| Projects | Make a small subscription, inspect one matching CVE and add a view. Exercise one native report in a test project. | Covered product, matching target, project report and member access. |
| Asset triage | Import the examples with independent prefixes, check evidence, assign a finding, record a decision, then test undo on an untouched batch. | Counts, revision, owner, due date, decision and batch history. |
| AI | Verify a permitted destination, run a synthetic Persian sample and compare it with the source. Try one approved CVE before automatic processing. | Model, prompt version, evidence, output quality, processing time and any error category. |
| SMTP | Confirm relay authorization and TLS mode with the mail team. Test a controlled inbox before enabling project routing. | Check result, received headers, recipient, right-to-left layout, Vazir or fallback font and severity color. |
| Telegram and Bale | Verify each bot and intended chat separately, then approve one test delivery per channel. | Chat identity, delivery time, event link, severity marker and history status. |
| Element | Follow [Element · Matrix](notifications.md#element--matrix) with a test room. Read one alert on each client your team uses. Invite a test account and confirm that the next message is held. | Confirmed session, approved member list, client results with versions and whether an alert appeared. |
| Stable alerts | Have two Persian readers approve every example. Run the comparison with your own model. Send one controlled alert per channel. | Reviewer names, comparison result, message text and receipt for each recipient. |
| Automation | Simulate a rule. Exercise review, rejection and approval using approved records. Check a repeated event and an event outside the policy. | Eligible and excluded counts, duplicate handling, reviewer and delivery record. |
| Reporting | Compare the same project and UTC period across eligible events, findings and deliveries. Download the workbook and PDF. | Totals by metric, export scope, Persian shaping, chart labels and time zone. |
| Operations | Compare job time, scheduler heartbeat, worker state, feed reachability and catalog updates. Test an acknowledgement in a sandbox. | Timestamps, incident transition and authorized audit export. |
| Restore | Follow [recovery](operations.md#backup-and-recovery) with the host agent and a separate isolated target. Verify data before planning cutover. | Archive identity, integrity check, restore time, decryption checks and operator sign-off. |

## Run the checks again

Use a disposable checkout, a dedicated test database role and a test configuration. The private checks create temporary data and expect a clean environment. Keep these separate from a live database. For a complete Docker rehearsal, run **Verify clean Docker install** in GitHub Actions. The [workflow](../.github/workflows/verify.yml) also runs when a verification branch is pushed. It uses isolated test volumes for clean installation and upgrade checks. A separate job installs the optional Matrix sender and sends through it to a temporary [Synapse](https://github.com/element-hq/synapse) homeserver. That job reads messages with an independent encryption client, not with Element itself.

```bash
python3 -m unittest discover -s tests -v
python3 deploy.py check
docker compose exec -T -e NIGHTWATCH_TEST_SCHEDULER_DB=1 airflow-scheduler python - < tests/verify_scheduler_security.py
docker compose run --rm --no-deps -T -v "$PWD/scheduler:/app/opencve/scheduler:ro" -e OPENCVE_WEB_BASE_URL=http://testserver webserver python manage.py test --noinput
docker compose exec -T webserver python manage.py shell -c 'import sys; exec(sys.stdin.read())' < tests/verify_private.py
```

Open `tests/json_viewer.html` from the extracted repository in a browser. Look for **PASS**. The check uses the repository's jQuery and viewer files. Recheck a real record with nested provider data after deploying the web template.

## Maintain the documentation

Edit the Markdown chapters and replace screenshots only with synthetic examples. Add the page to the navigation in `tools/build_handbook.py` when adding a chapter. Run the following in a separate documentation environment from the repository root. Commit the regenerated `docs/index.html` with its sources.

```bash
python -m pip install markdown-it-py==4.0.0 mdurl==0.1.2
python tools/build_handbook.py
```

To refresh the route directory, first enter the application's configured Python environment and run the following from the repository root. Then rebuild the handbook.

```bash
cd web
python manage.py shell -c "exec(open('../tools/handbook_routes.py').read())"
cd ..
```

Check offline search, open a result and follow its next link. Confirm that the screenshots load with networking disabled. Search terms such as `anonymous SMTP`, `bot token`, `backup test` and `cvss31` should take a reader straight to a relevant section.

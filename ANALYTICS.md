# Analytics and reporting

Sign in and open **Company insights → Analytics & reports** at `/analytics/`. A project must be active, accessible and grant permission to view project notifications. The dedicated `report-worker` prepares each report in the background. The browser checks progress automatically. The application rechecks the organization and all selected projects on every download. A revoked grant invalidates an old export URL.

## Weekly review

1. Choose Products and Vendors, **Last complete week** and the reporting time zone. The week starts Monday at midnight in that zone. Rolling windows cover 24 hours, seven days or 30 days. Each comparison uses the preceding interval of the same length.
2. Start with **Simulate email**. Check each project separately and the combined result. Switch to Telegram or Bale to see smaller batches. Choose **Saved smart routes** to replay the current rules with their own recipients, settings and quiet hours.
3. Review the coverage gaps, policy dates, subscription counts and scope IDs. An ID changes when the set of subscriptions changes. Both periods use today's rules. Missing history can depress either total. Some installations keep Airflow data separately and cannot report the last successful import.
4. Open an individual number or **Source records**. Use **Independent projects** for the separate estimates and **Route decisions** for the combined forecast. The source search only affects the screen.
5. Use **PDF** for a one-page management report with a deterministic Persian summary, five priorities and available owner and due date information. Use **Excel** for the corresponding totals and filterable source sheets. Both downloads reflect the applied project and period filters. They contain internal information. Store them accordingly.

## Background processing and limits

- Select up to 20 projects. The worker processes one job at a time. Reopening the same report while it runs reuses the pending job.
- For five minutes after completion, drill-downs, PDF and Excel use a private snapshot for that user and scope. An export may need its own preparation step and expires with its source. Check the reporting interval after a new import or a change in access or settings.
- Each selection window allows up to 50,000 change records, 10,000 candidate CVEs and 10,000 project matches. Other bounded queries allow 10,000 rows each. Each snapshot or file has an 8 MiB limit before encryption. If the report exceeds a limit, shorten the period or reduce the number of projects.
- The queue allows two pending or running jobs per user, eight per organization and 24 overall. Including unexpired results, the limits are 12 jobs per user and 80 overall. The worker removes expired records from PostgreSQL. Database backups may retain encrypted snapshots. Protect them together with the application secrets.
- The Compose worker sets a 90-second SQL statement timeout and a five-minute job alarm. See [report troubleshooting](docs/reports.md#troubleshooting-reports) for status messages and operator checks.

## How to interpret the figures

Each current match counts once per project and CVE. The distinct total counts that CVE once across all selected projects. The overlap count includes a CVE once if it matched multiple projects. Vendor and product charts count distinct CVEs for each matched subscription. The same CVE can appear in more than one bar.

The simulator assumes one example destination per provider and a daily cutoff of 08:30 in the selected zone. New KEV and Critical alerts are immediate, High items require approval for a daily digest and Medium items enter a Monday digest. Other items remain on the dashboard. Saved rules use their configured schedules. A late approval moves to the next eligible cutoff. The report never activates a route, enrolls a project, calls the model or submits a message.

**Ready batches** includes factual items and currently validated queued approvals. **If approved** adds drafts available under the estimated quota if reviewers approve in time. The estimate assumes an available model and timely processing. The daily budget is organization-wide and resets at midnight UTC. A missing budget is shown as unknown and the simulation then shows unconstrained demand. The preview replays the latest qualifying event in each project. Future changes, worker backlogs, new suppressions, failures and legacy actions can change actual delivery.

A shared draft can need multiple decisions. An AI approval applies only to its own route, content and evidence. Assign a primary and optional backup in **Notifications → Automation**. Both need current project management rights. The assignment log identifies who saved each revision. Review the dated CNA evidence and verify any fix against the vendor. A conflicting version statement requires a documented edit before approval. An affected upper bound alone cannot establish that a release is fixed.

## Measurements

- **AI** counts real preview runs separately from synthetic samples and shared drafts. Retries add measured attempts. To estimate costs, a staff superuser who administers the organization can enter the effective UTC date, currency and prices per million input and output tokens. Rates are specific to the endpoint and configured model. Add a new effective date when pricing changes. The priced subtotal excludes records without complete usage or applicable pricing. Distinct currencies stay separate.
- **Delivery** groups records by creation time and shows their latest status. Acceptance divides accepted logical batches by terminal submitted batches with a known message ID. Retries retain the ID. An uncertain outcome stays unresolved and must be reconciled before resending. Acceptance confirms the provider took the message. An inbox receipt requires independent confirmation.
- **Timing** uses measured timestamps only. The first successful local KB processing completion observed after an event is a proxy for import time. Median and nearest-rank P95 include the number of usable records. Quiet wait measures time from queueing to the quiet-hours release and can include scheduled waiting.
- **Retention** records daily project and provider counts before deleting resolved delivery details after 30 days. Aggregates cover up to 365 days by UTC completion date. Uncertain items remain available for investigation. The archive is separate from the creation-date report. No earlier history is fabricated.
- **Exposure** covers current active project findings independently of catalog matches. A notification never closes a finding. Assignment and overdue counts are current snapshots. Fix times and reopen events refer to the selected interval. Exceptions include expired reviews and the next seven days.

## Deployment and verification

Follow the [upgrade procedure](docs/installation.md#safe-upgrade-and-rollback). The web initialization job applies `dashboards.0011_report_job`. Confirm that `docker compose ps report-worker` shows a healthy service. Open a one-project report, inspect its source records and download both file formats. The PDF embeds Vazir under its bundled SIL Open Font License.

Use an isolated PostgreSQL test database for `python manage.py test dashboards.test_reporting dashboards.test_report_queue dashboards.test_automation`. Fixtures cover overlapping subscriptions, late approvals, retry accounting, permissions, backup assignment, measured cost, formula-safe exports and zero-volume reporting. Two project matches for the same High CVE at one equivalent destination should yield one new draft, two decisions, zero ready batches and one possible batch. A compatible digest of 21 email items needs two batches. Seven chat items need three.

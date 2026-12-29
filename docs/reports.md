# Company insights, analytics and reporting

[Handbook](README.md) · [Project subscriptions](workspace.md) · [Smart CVE selection](selection-ai.md) · [Notifications](notifications.md)

Sign in, switch to the organization you want to review and open **Company insights** in the sidebar. Start with the question you need to answer.

| Question | Page | What it counts |
|---|---|---|
| What changed for our subscribed vendors? | [Overview](#company-overview) · `/company/` | Catalog CVEs by creation or last update date |
| Which product lines drove the difference between two vendors? | [Compare vendors](#compare-vendors) · `/company/compare/` | Matching products on one shared scale |
| Which subscribed products have known exploitation? | [Known exploitation](#known-exploitation) · `/company/kev/` | CISA Known Exploited Vulnerabilities (KEV) listings from all years |
| How many alerts and reviews should we plan for? | [Workload forecast](#forecast-alerts-and-review-work) · `/analytics/#work` | Read-only simulation for the selected projects |
| Did our providers accept the messages? How much did AI cost? | [Recorded outcomes](#measure-delivery-and-model-usage) · `/analytics/#delivery` | Recorded delivery and model activity |
| Who owns the outstanding work? | [Risk and decisions](#review-findings-and-analyst-decisions) · `/analytics/#exposure` | Current findings and review history |
| How do I share a weekly management summary? | [PDF and Excel](#export-a-persian-pdf-or-excel-workbook) · `/analytics/` | A private snapshot for the applied projects and period |

The first three pages use active projects you can access. **Analytics & reports** additionally requires permission to view project notifications for each included project. The **Reports** tab inside an individual project covers that project's executions. See [Workspace](workspace.md) for that history.

## Company overview

![Company Overview with project, vendor, tag and date controls and matching CVE counts](images/company.png)

For a morning check of network-accessible Microsoft CVEs updated in the past week, open **Company insights → Overview**.

1. Select the project that subscribes to Microsoft or a relevant Microsoft product. Choose **Apply** to refresh the available options.
2. Select **Vendor → Microsoft**, **Attack vector → Network** and **Privileges required → None**. Leave **Subscribed product** at **All matching products** initially.
3. Set **Date field → Last updated**, **Period → 7 days** and **Exploitation → All CVEs**. Choose **Apply**. Read the UTC dates in the header.
4. Open **Critical** in the **Severity** chart. Check the matching records, then open a CVE ID to inspect affected versions and references.
5. Choose **Clear chart selection** to keep your filters. Switch **Exploitation** to **KEV only** to narrow the results to known exploitation. **Reset** clears all filters.

An equivalent starting link across accessible projects is `/company/?vendor=microsoft&av=N&pr=N&date=updated_at&days=7`. It requires the vendor to be available in the active organization. A colleague opening the same link may see a different project scope.

### Choose the right filter

| Control | How it works |
|---|---|
| Project | Defaults to all accessible active projects. Select one to isolate a team's coverage. |
| Vendor and Subscribed product | A vendor subscription covers its matching products. The product dropdown lists explicitly subscribed products only. Selecting one limits the results to that vendor and product pair. |
| My feature tag | Recognizes your personal tags named exactly `vpn`, `webadmin`, `identity` or `filesharing`. Create the lowercase tag in Settings, apply it to a CVE and refresh. Web management corresponds to `webadmin`. |
| Rank groups by | **Most CVEs** ranks by volume. **Name A–Z** makes an alphabetical check easier. Ranked charts can show only ten groups. Narrow the scope to find another group. |
| Attack vector and Privileges required | These come from the selected CVSS vector. Use **Unknown** for records without a usable value. **None** under privileges means the vector specifies no prior privileges. |
| Date field and Period | Defaults to **Created** and **28 days**. Windows cover 7, 28 or 84 UTC calendar dates including today so today's interval is partial. The 7-day chart has daily bars. Longer windows use seven-day groups. |

### Read the charts and underlying records

**Matching CVEs** counts distinct records. A single record can occur under several products, vendors and personal tags. Adding their bars can overstate the size of the queue. Open a chart label or a nonzero cell to see the records behind it, 20 per page.

- **Severity** uses the first valid score in order of CVSS 3.1, 4.0, then 3.0. Critical starts at 9.0, High at 7.0 and Medium at 4.0. A positive score below 4.0 is Low. Zero is None and a missing usable score is Unscored.
- **Trending products** shows up to seven current products ranked by the change in CVE count over the preceding equal-duration interval, largest increase first. Read the baseline timestamps. **New** means the prior count was zero.
- **Severity by vendor** shows the eight vendors with the most matches. One CVE contributes once per vendor. Open the High or Critical cell to check the records behind a spike.
- **CVSS severity vs EPSS probability** includes only CVEs with both values. Large dots represent more records in a score range. The probability scale expands lower values. Use **Data by score range** for exact intervals or keyboard navigation. A missing EPSS score removes a record from this plot.
- **Newly added to CISA KEV** uses the listing date. Open **Counts by date** to inspect a time bucket. A CVE published years ago may appear here even if it falls outside the Created window.

## Compare vendors

![Compare vendors showing the two vendor selectors and product counts on a common scale](images/compare.png)

Open **Company insights → Compare vendors**. Choose two different subscribed vendors, for example Microsoft and Cisco. If only one is available, choose **All accessible projects** and apply again. Set the same date field, period, vector and privilege criteria for both sides.

The product bars share a scale. The count above each side is the distinct total for that vendor. A record affecting several products can appear in several bars. A vendor-only record can contribute to the total without a named product. Open a bar to isolate one product or a **Severity by vendor** cell to isolate one side and rating. The general **Severity** chart covers the combined selection.

Check the breadth of your subscriptions before comparing the totals. A vendor-wide subscription and a single product subscription cover different populations. Use this comparison to decide where to spend review time. Confirm local exposure against the asset inventory.

## Known exploitation

![Known exploitation with subscribed product filters and all-age CISA KEV results](images/kev.png)

Open **Company insights → Known exploitation**. Choose a project and vendor, then select **Apply**. The all-ages list is ordered by the date added to KEV. **Listed CVEs by product** also lets you inspect products covered by a vendor-wide subscription.

For a weekly review, open **Newly added to CISA KEV → Counts by date**. On this page the timeline covers the last 30 UTC dates. Use the date rows for your review window. Return to the full records to check older entries that may still matter.

For example, consider a CVE first published last year and listed in KEV yesterday. A seven-day **Created** report can omit it from the headline total. The KEV additions chart can still show it yesterday. Check the affected version, deployed build and remediation evidence before raising a finding.

## Build a weekly monitoring report

![Analytics and reports with project selection, reporting period, forecast and coverage totals](images/analytics.png)

1. Open **Company insights → Analytics & reports**. Select the projects under review, for example **Products** and **Vendors**.
2. Choose **Last complete week** and **Asia/Tehran** or **UTC**. The last complete week runs from the preceding Monday at midnight to the start of this Monday in the selected zone. The alternative **24 hours**, **7 days** and **30 days** are rolling periods ending when the report request enters the queue.
3. Set **Forecast → Simulate email** and choose **Apply**. Check the current and prior date ranges, last successful import and history gaps. An unavailable import time can occur when the scheduler keeps its metadata in a separate database.
4. Open **Rules & scope**. Record the policy revision, update time, subscription count and scope ID. The ID summarizes the subscribed keys. A policy edit can change the revision while the subscription set stays the same.
5. Read **Subscription coverage**. Select **Multi-project CVEs** to see where work overlaps, then open **excluded matches** for the reasons records dropped out. **All trends** exposes groups beyond the five displayed for each subscription type.
6. Review workload, recorded outcomes and current findings. Export the report after confirming the organization and projects.

The initial view uses seven rolling days, Asia/Tehran and simulated email. Both periods replay today's subscriptions and selection rules. Preview can include a project with an inactive selection policy. Missing change details can reduce coverage. A zero result with history gaps warrants an import check.

### Wait for a report

Select up to 20 projects. **Preparing your report in the background** means the reporting worker has a request to process. Keep the tab open to see the result automatically. If automatic checks stop, choose **Check now**. Returning with the same filters while a report runs reuses your request.

A completed report stays available to you for five minutes. Searching and changing source tables use that snapshot. A new import or a change in project access or selection rules can trigger a new report sooner. Check the dates and coverage before comparing totals.

### Reconcile the totals

Suppose one CVE matches Products and Vendors, and a second CVE matches only Vendors. **Selection totals** shows three matches, two distinct CVEs and one overlapping CVE. Each matching project contributes one row per CVE even when several of its subscriptions match.

**Company Overview** counts catalog records in its date window. **Analytics & reports** checks qualifying events against project rules. An old CVE may enter the report after a new KEV listing. A recently updated CVE may be excluded when the selected events did not occur. For routing, zero and missing scores are grouped as Unknown.

## Forecast alerts and review work

The **Workload** section estimates what the selected scenario would produce. It makes no model calls, sends no messages and leaves project enrollment and routes unchanged.

| Forecast | Assumptions |
|---|---|
| Simulate email | One example destination shared across projects. Compatible digests hold up to 20 items. |
| Simulate Telegram or Simulate Bale | Same example policy with up to three items per compatible digest message. |
| Saved smart routes | Uses current smart routes, recipients, authorization, reviewers, quiet hours and schedules. Inspect blocked and paused outcomes. |

The example policy sends immediate factual alerts for new KEV entries and Critical CVEs. High items require review for the 08:30 daily digest. Medium items enter Monday's digest. Lower and unknown scores stay on the dashboard. Cutoffs use the current clock. Late approvals can move an item to the next eligible cutoff.

Open **All stages, exclusions and quiet hours** for the full breakdown. **Ready batches** includes factual messages and validated queued approvals. **If approved** adds eligible drafts assuming timely approval. Inspect **Reviewer workload & cutoffs** for local route times and UTC cutoffs. The **pending now** link opens the current review queue.

For a High CVE matched by two projects at the same example destination, with fresh evidence, sufficient quota and no past draft or dispatch, expect one new draft, two decisions, zero ready batches and one possible batch. Shared evidence saves generation work. Each project and destination retains its own review decision. The combined forecast removes duplicate deliveries. Compare **Independent projects** with **Route decisions** to see why adding individual forecasts can overcount.

Another check is a digest of 21 compatible email items in one route and window. Expect two batches. Seven compatible chat items need three. Different recipients, routes and cutoffs can increase the total.

The forecast assumes model availability and timely processing. An unknown quota shows unconstrained demand. The organization budget resets at midnight UTC. Review **Deferred requests**, schedules, suppressions and the legacy actions warning before enabling [automation](notifications.md#automation).

## Measure delivery and model usage

### Provider acceptance and timing

**Delivery** uses project delivery items created in the selected period and shows their latest states. **Accepted** counts items. **Acceptance %** divides accepted batches by terminal submitted batches with a known message ID. A digest of ten accepted CVEs can represent one accepted batch. Retries retain their logical message ID.

Open **Delivery items** and search for the CVE, then compare the message ID, attempts, due time, submission time and final state with [notification history](notifications.md#history). An uncertain result needs reconciliation with the provider before any resend. Provider acceptance alone cannot establish that the message reached an inbox.

**Timing in minutes** reports the median, nearest-rank 95th percentile and number of usable measurements. Refresh uses the first observed successful local knowledge-base processing completion after an event. Quiet wait can include scheduled waiting. Check sample size before drawing conclusions from missing or unusually low figures.

Resolved details older than 30 days are eligible for cleanup. **Retained daily totals** groups archived counts by project, provider and UTC completion date for up to 365 days. Uncertain items remain available for investigation. Keep archived completion dates separate from creation-date figures.

### Configure AI prices and check estimated cost

An active staff superuser who is also the organization owner or administrator can enter a rate after an [AI endpoint](selection-ai.md#ai-manager) exists.

1. Under **AI activity & estimated cost**, expand **Manage prices per million tokens** and confirm the displayed model.
2. Enter the effective UTC date, a three-letter uppercase currency such as `USD`, and nonnegative input and output prices per million tokens. Use the provider's actual rates.
3. Choose **Save rate**. Each model and endpoint accepts one entry per effective date. Add a later date when pricing changes.
4. Open **Generation records** to check token counts, currency and rate date. For an illustrative input rate of 2 and output rate of 8, 10,000 input tokens plus 1,000 output tokens cost 0.028 in that currency.

The priced subtotal excludes runs with incomplete usage or no applicable rate. Each currency stays separate. Shared drafts consume no additional generation. Retries add measured attempts. Synthetic samples appear separately for administrators viewing all reportable projects. **Unknown** can mean pricing is unavailable to the viewer.

## Review findings and analyst decisions

**Risk & decisions** combines two time perspectives. Open, assigned and overdue findings are current snapshots for active assets in selected projects. Fix times and reopen events refer to the applied period. Exceptions due include expired risk reviews and the coming seven days.

Open **Asset findings** for the owner, due date, evidence, status and finding ID. Follow **Needs attention** to act on a finding. **Review history** covers decisions about notification drafts. An approved message leaves the asset finding open until that finding is resolved separately.

**Five priorities for review** favors matches with confirmed open findings, then new KEV listings, existing KEV status, score and most recent event. The summary can show a single owner and due date for a CVE that has several findings. Review all affected assets before assigning work.

## Export a Persian PDF or Excel workbook

- **PDF · فارسی** creates a single A4 page with embedded Vazir, a Persian summary calculated locally from report data, up to five priorities, available ownership and deadlines, delivery counts and coverage caveats. This feature works without a configured model.
- **Excel** creates an XLSX workbook. Start on **Report** for the applied filters, then use the filterable source sheets to reconcile figures. Times follow the selected zone unless the column specifies UTC.

Choose **Apply** before downloading. The worker prepares each file from your report snapshot. Leave the tab open until the download starts, then choose **Return to report**. Each download rechecks the organization and project grants. Both files expire with their snapshot. If it expires between downloads, compare the report dates and generate both files again from the same report. Save the files in an approved internal location because they can contain operational data, assignments and findings.

### Trace one CVE before sharing

Open **Source records**. Choose **CVE matches** under **Source**, enter the ID in **Find within source** and choose **Search**. Repeat with **Route decisions**, **Delivery items**, **Review history** and **Asset findings**. Search matches text across the selected table, ignores case and accepts up to 130 characters. Tables show 40 rows per page. **Clear** restores that source.

The search only narrows the on-screen table. The workbook still includes the full authorized source sheets for the applied scope. To exclude a project from a download, deselect it at the top and apply again.

## Troubleshooting reports

| Symptom | Next check |
|---|---|
| Company insights is missing or the page returns 404 | Switch organization, confirm active project access and reopen from the sidebar. Old links may refer to a removed project. |
| No reportable projects | Check the permission to view project notifications. Select at least one eligible project before applying. |
| A product or tag disappeared | Reapply the project and vendor, then check explicit product subscriptions and personal tag spelling. Clear stale selections with **Reset**. |
| A chart link expired or a filter returns 400 | Reopen the base page. Use each company filter once and choose a current chart entry. |
| The forecast has matches but no deliveries | Check the scenario, route state, review queue, cutoff and selected event. A simulation by itself creates no dispatch records. |
| Totals changed after a policy update | Compare the selection revision, scope ID, date boundaries and history gaps. Preserve dated exports when an exact historical comparison is needed. |
| Preparing a report or download (202) | Wait for the automatic check. If progress stalls, choose **Check now**. An operator can check the worker below. |
| Report too large (422) | Try one project and 24 hours. Limits apply to records examined in both periods and the size of the snapshot or file. The result can exceed a limit even when only a few matches are visible. |
| Report capacity is busy (429) | Wait a minute before retrying. Keep at most two pending requests per account, including downloads. Ask the operator to check the proxy address if many users see this together. |
| Report unavailable (503) | Confirm your access, wait a minute and reopen the report. Ask an operator to check for worker failures if it persists. |
| A saved export link stopped working | Reopen **Analytics & reports** in the intended organization, reselect the authorized projects and generate a new link. |

From the active Compose directory, an operator can check the background process and the last startup migration.

```bash
docker compose ps --all report-worker web-init
docker compose logs --tail 50 report-worker
docker compose exec -T webserver python manage.py migrate --check
```

Expect a healthy worker, a successful exit from `web-init` and no unapplied migrations. Follow the [upgrade procedure](installation.md#safe-upgrade-and-rollback) if the service or schema is missing. See [processing limits](../ANALYTICS.md#background-processing-and-limits) for queue capacity and timeouts.

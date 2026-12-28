# Asset inventory, Needs attention and analyst decisions

[Handbook](README.md) · [Project access](workspace.md#organizations-and-roles) · [Analytics and reports](reports.md) · [Operations](operations.md)

**Which of our installations should we investigate first?** A subscription tells the team which technologies to follow. Inventory adds the installed version, environment, exposure and service owner. A finding links one inventory record to one CVE. Two installations of the same software can have different owners, deadlines and decisions.

| Goal | Start here |
| --- | --- |
| Load a spreadsheet | [First import](#first-import) · [CSV fields](#csv-fields) |
| Import a software bill of materials (SBOM) | [CycloneDX and SPDX](#cyclonedx-and-spdx) |
| Correct a version or undo an upload | [Updates, removals and reversals](#updates-removals-and-reversals) |
| Explain a match or a missing result | [How version matching works](#how-version-matching-works) |
| Assign reviews and follow overdue work | [Needs attention](#needs-attention) · [Priorities and deadlines](#priorities-and-deadlines) |
| Record a fix, exception or false positive | [Review one finding](#review-one-finding) |
| Diagnose an empty queue or failed save | [Troubleshooting](#troubleshooting) |

## First import

![Asset inventory showing the access project, service owner and match count for each product](images/inventory.png)

Start in a test organization with an active project. Use the sample files for a walkthrough only. Versions and exposure labels are illustrative.

1. Check the organization in the Console. As an organization **Owner** or **Admin**, open **Asset inventory** (`/inventory/`) and expand **Import CSV or software inventory**.
2. Select **Access project**. Members with access to that project can read the records and review history. Choose a project whose membership is appropriate for the data, including service names and evidence. Use short internal IDs and keep secrets out of files and notes.
3. Save [assets.csv](examples/assets.csv) locally or select **Download CSV template** (`/inventory/?template=1`). The template contains a sample row. Replace it before importing real data.
4. Choose the CSV and click **Preview file**. On a first import with unused IDs, the example should show **New** for `LAB-WEB-PHP` and `LAB-WEB-HTTP`. Compare **Previous** with **Proposed**. A preview is saved separately from active inventory.
5. Check every error before confirming. The page shows the first five problems. **Download error list** provides the record number, asset ID and problem for all invalid rows. **Apply valid changes** skips invalid rows. If the batch must be complete, choose **Cancel**, correct the file and preview again.
6. Confirm from the same user account within one hour. In **Monitored products**, expand **Identifiers and source** and verify the imported values. New or updated rows show **Checking catalog…** until processing finishes.
7. Click an asset ID to open **All matches** for that record. For example, `/attention/?asset=LAB-WEB-PHP&tab=all`. Match counts depend on the catalog loaded on this installation.

## CSV fields

Use UTF-8 CSV with a header row. The importer accepts a UTF-8 byte order mark. Each upload must contain **1–500** records and fit within **1 MiB**. Each field can contain up to 240 printable characters. Keep headers exact and unique. Omit unused optional columns or supply empty cells for them.

| Column | Required for an upsert | Meaning and example |
| --- | --- | --- |
| `asset_id` | Yes | Stable identifier for one installation and product, for example `LAB-WEB-PHP`. Use 1–120 letters, digits, dots, dashes or underscores. |
| `vendor` | Yes | Exact catalog vendor ID, for example `php`. |
| `product` | Yes | Exact product ID under that vendor, for example `php` or `http_server` under `apache`. |
| `version` | Yes | Installed version as text, for example `8.2.3`. Check that spreadsheet software preserved periods and trailing zeros. |
| `environment` | Yes | Free text, for example `Lab`, `Staging` or `Production`. |
| `exposure` | Yes | `internet-facing`, `internal`, `isolated` or `unknown`. |
| `owner` | Yes | Free-text service owner such as `Web team`. The accountable analyst is selected separately on each review. |
| `platform` | No | Operating system or platform such as `Ubuntu`. Distribution names can trigger a backport check. |
| `package` | No | Package identifier or package URL, for example `pkg:npm/react@18.2.0`. |
| `build` | No | Installed build or distribution release. A populated value prompts manual verification when version evidence exists. |
| `importance` | No | `critical`, `high`, `normal` (default) or `low`. This describes the asset's business importance. |
| `advisory` | No | Vendor bulletin reference or short evidence to review. |
| `action` | No | `upsert` (default) creates or replaces the row. `remove` archives it. |

Check catalog IDs in **Vendors** before upload. The importer trims fields, folds case in vendor and product names and replaces runs of whitespace with underscores. It rejects `$`, a standalone `*` or `-` in those identifiers. A syntactically valid name can still have no catalog matches. Blank, `NONE` and `NOASSERTION` fail validation for required upsert fields.

One server running two products needs two IDs. IDs must be unique within the organization, including across projects. Duplicate IDs in a file invalidate all occurrences of that ID. Archiving keeps an ID reserved to the original access project.

## CycloneDX and SPDX

The same import form accepts **CycloneDX JSON** with `components` and **SPDX 2.x JSON** with `packages`. Download [components.cdx.json](examples/components.cdx.json) or [packages.spdx.json](examples/packages.spdx.json).

1. Choose the access project and JSON file. Expand **For CycloneDX or SPDX 2.x JSON, set system details here**.
2. Supply **System ID** `LAB-APP`, **Owner** `Web team`, **Environment** `Lab`, **Platform** `Linux`, **Exposure** `internal` and **Importance** `normal`. Every component inherits these values. The system ID accepts 1–48 ASCII letters, digits, dots, dashes or underscores.
3. Select **Preview file**. Expect two components from the CycloneDX example, including a nested component, or one package from SPDX. Check vendor, product, version and package before applying. Use a different system ID to model a different installation.
4. Keep the system ID stable across upgrades. The generated ID is the system ID, a dash and the first 16 hexadecimal digits of the SHA-256 digest of the case-folded `vendor/name`. Version changes retain the ID when vendor and name stay the same.

| Inventory field | Mapping |
| --- | --- |
| Vendor | First available `group`, supplier name or `publisher`. A supplier string can start with `Organization: `. |
| Product | Component or package `name`. |
| Version | `version` or `versionInfo`. |
| Package | CycloneDX `purl` or the first SPDX external reference with `referenceType` equal to `purl`. |

Both sample files contain `facebook/react`. With the same system ID they refer to the same installation. Compare the preview if switching SBOM formats. If a single SBOM lists two versions of one vendor and product, both generate the same ID. Use CSV with distinct, stable IDs for parallel versions. Use CSV also when package group names differ from catalog IDs. A package URL alone cannot replace a missing vendor or product.

## Updates, removals and reversals

- **Update** by reusing the ID in its original project and providing the full new row. Preserve all optional values you want to keep. An omitted optional field can clear an existing value or reset importance to normal. An unchanged row needs no further action.
- **Remove** explicitly. Leaving a row out of a later upload preserves the existing record. Keep the required headers, supply the ID and set `action` to `remove`. The other cells may be empty in a removal row.
- **Reverse** via **Recent imports → Applied batch → Reverse this import → Confirm reversal**. The list shows the 12 most recent previews and imports visible to the administrator. Reversing restores prior inventory values and archives rows created by that batch. Resolve conflicting changes in reverse order, newest first.
- **Recheck** after applying or reversing. Changes hide previous matches while the worker checks the asset again. Reactivated findings return for review. Existing decision history remains available on reactivation. Unapplied previews older than a day are cleaned up by the worker.

For example, to archive only the lab HTTP server record, preview this CSV in its original project and confirm that **Remove** appears on exactly one row.

```csv
asset_id,vendor,product,version,environment,exposure,owner,action
LAB-WEB-HTTP,,,,,,,remove
```

## How version matching works

The `inventory-worker` checks the local CVE catalog for the exact vendor and product pair. This process uses the imported inventory and local provider records. It does not connect to your servers to discover installed software. Project subscriptions control project tracking and sharing. Inventory matching can surface a CVE outside those subscriptions.

For candidate CVEs the worker checks NVD configuration records and affected-version statements from the CVE Numbering Authority (CNA). It can compare explicit versions and simple dotted numeric bounds. In a hypothetical range **2.1 inclusive to 2.2 exclusive**, version `2.1.4` falls inside, `2.2` falls outside and `2.1.4-lab1` requires an analyst to verify ordering.

| Assessment | Interpretation and next step |
| --- | --- |
| Confirmed | The recorded version matches affected evidence. Check deployment prerequisites, platform and installed fixes before acting. |
| Needs review | Additional conditions, ambiguous ranges, specified builds, distribution backports or conflicting evidence need a human decision. Read the vendor advisory. |
| Unaffected | The assessed evidence excludes the installation or an analyst recorded that decision. Check **All matches** to see it and document why the exclusion applies. |
| Unknown | Product matched but no usable version evidence was available. Obtain package details and the source advisory. |

The detail page summarizes up to six evidence ranges and indicates when more were assessed. **Source record** opens the CVE. **Imported evidence** exposes the inventory fields used in the review. Distribution packages can carry a security fix without changing the upstream version. Check the build against the distribution bulletin before overriding an assessment.

## Needs attention

![Needs attention showing the alert digest, queue tabs, version filter and review rows](images/attention.png)

Open `/attention/`. Every row is one asset and CVE, even if several projects follow the same product. The asset and assessment filters narrow the tab counts. Choosing **Filter** opens **All matches** with that assessment. Select a queue to narrow it further. **Clear asset** returns to the general queue.

| Queue | URL parameter | Includes |
| --- | --- | --- |
| Needs attention | `tab=open` | Open work except findings assessed as Unaffected. |
| Unassigned | `tab=unassigned` | Open work without an accountable analyst. |
| Assigned to me | `tab=mine` | Your open work. |
| My alerts | `tab=alerts` | Your urgent, overdue or escalated work and exceptions due for review within seven days. Admins also see unassigned alert work and all accessible near-term exceptions. |
| Overdue | `tab=overdue` | Open work with a due date before today. |
| Exceptions | `tab=accepted` | Risk accepted with a future review date, or awaiting the expiry check. |
| Resolved | `tab=closed` | Resolved and Not applicable decisions. |
| All matches | `tab=all` | Every active finding in scope, including Unaffected and closed decisions. |

Bookmark `/attention/?result=review&tab=unassigned` to find ambiguous matches that still need an analyst. Other assessment values are `confirmed`, `unaffected` and `unknown`. Escalations sort first, followed by exception review dates, priority and due date. Each page contains up to 25 reviews.

**Priority alerts** groups your alerts by project. The queue displays this digest inside OpenCVE. Entering a service owner's name does not configure outbound delivery. See [Notifications](notifications.md) for delivery settings. **Time to first assignment** and **Time to resolution** show median elapsed hours across the filtered selection, independent of the current tab. The latter uses findings currently marked Resolved.

## Priorities and deadlines

The worker evaluates priority from top to bottom. CVSS uses the first valid score in order 3.1, 4.0, 3.0. Critical begins at 9.0 and High at 7.0. An asset with **high** or **critical** importance counts as important in this table.

| Priority | Rule | Initial calendar days |
| --- | --- | --- |
| Urgent | A KEV date is present, or an internet-facing asset has a Critical CVE and either important business impact or a confirmed catalog assessment. | 2 |
| High | Any remaining internet-facing or important asset, High or Critical CVE, or EPSS of at least 10%. | 7 |
| Routine | All remaining matches. | 30 |

A critical CVE on an internal asset without a KEV date therefore receives **High** priority. An internet-facing, high-importance asset with the same CVE receives **Urgent**. Assessment and work priority answer different questions. Review both before deciding.

Owners and admins can open **Organization deadlines** and choose **Save deadlines**. Use whole days from 1 to 365, with Urgent ≤ High ≤ Routine. Saving this policy preserves existing due dates. New and reopened reviews use the current policy. A priority increase can shorten an existing deadline. A decrease alone does not extend it. Overdue work and expired exceptions are escalated by the inventory worker.

## Review one finding

![Asset review showing the evidence, service context, analyst controls and decision history](images/finding.png)

1. Select the CVE and asset link in **Needs attention**. Check **Source record**, installed version, **Imported evidence**, exposure and **Project context**. The page lists other accessible projects subscribed to this technology.
2. Choose an active **Accountable analyst**. Editing and assignment require the project permissions to assign, change tracker status and comment. A viewer can read the evidence.
3. Leave **Assessment** on **Use catalog evidence** or choose a reviewed assessment. Select **Status**, check **Due date** and supply a meaningful note under **Evidence, fix or next step**. The note is required and limited to 3,000 characters.
4. Decide whether to share a comment or synchronize the project tracker. Leave both checkboxes clear for an asset-only review.
5. Click **Save review**. Read **Decision history** for the actor, note, version, assessment, due date and timestamp. Confirm that the item appears in the expected queue.

### Choosing a status

| Situation | Decision |
| --- | --- |
| Waiting for evidence | Use **To evaluate**, **Pending review** or **Analysis in progress**. Name the missing evidence and who will obtain it. |
| Analysis complete, fix pending | Use **Evaluated** or **Remediation in progress** and give the change reference. Both remain open. |
| Fix verified | Choose **Resolved**. Record the verified build and validation date. Update the inventory to reflect the installation and check any resulting reassessment. |
| Evidence excludes this installation | Choose **Unaffected** and **Not applicable**. Explain the vendor statement, platform condition or backport. The effective assessment must be Unaffected for this status. |
| Business exception | Choose **Risk accepted**, provide a future **Review date for accepted risk**, record approval and mitigating controls. At expiry the worker returns the item to **Pending review**, sets the due date to that day and escalates it. |
| Closed work needs more evidence | Select an analyst, enter a **Reason to reopen** and click **Reopen for review**. Reopening assigns a fresh deadline. Previously unaffected findings return to **Needs review**. |

A hypothetical backport decision might read as follows.

> The package team confirmed that bulletin LAB-042 covers build 2.4.57-lab1 on this image. Verified the deployed build against the signed package inventory. Recheck if the image changes.

### Sharing and changes to evidence

- When the CVE is in project subscriptions, **Add note to … comments** copies the asset ID and note into the project discussion. Review sensitive details before sharing. The page shows up to 20 recent project comments.
- **Also update this project's CVE assignee and status** writes both values to the project tracker. This requires a subscribed CVE and a single active finding for that CVE in the project. If several assets are affected, save separately without synchronization.
- New matches can inherit the project assignee and an open project status. A project closure alone cannot verify a fix on a specific installation.
- Changed evidence or a reactivated match archives the previous evidence, clears the previous assessment override and returns the finding to **Pending review**. Review the new evidence before closing it again.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The import form is missing or the page returns 404 | Verify the active organization, organization role and project access. Owners and admins handle uploads, previews, error downloads and reversals. |
| “This file makes no changes” | Check for unchanged rows or validation errors. Review the error CSV and fix all duplicate IDs. |
| “Preview the file again” or “Assets changed after this preview” | Use the original uploader within one hour. If inventory changed, create a fresh preview or reverse conflicting newer batches first. |
| “Checking catalog…” persists or “Check deferred” appears | Inspect the inventory worker below. Large products need multiple passes. A deferred check is retried. |
| No matches appear | Confirm the worker finished. Compare both exact product identifiers with the local catalog and check source freshness. Use **All matches** and clear assessment filters. Zero rows cannot establish that an installation is safe. |
| “Someone updated this review” or “Organization changed” | Reload, confirm the organization, read the newest decision and reapply only changes that still make sense. |
| A closed review has no status dropdown | Choose **Reopen for review** first. An Unaffected assessment requires **Not applicable** or **Resolved** to save. |
| Sharing fails | Confirm the current subscriptions and number of active assets for that CVE. Clear sharing options and save the asset decision again. |

### Operator checks

From the deployment directory, inspect the service and its recent messages. Keep logs inside the authorized support team.

```sh
docker compose ps inventory-worker
docker compose logs --tail=80 inventory-worker
```

The worker runs `review_assets --watch`. It takes up to ten assets per pass and processes up to 40 catalog entries per asset per refresh. Completed assets become eligible for checking again after roughly 15 minutes. A pass sleeps ten seconds when processing assets and one minute when idle. A queue of imports can extend the time to completion. See [Operations](operations.md) for wider service and feed checks.

[Back to the handbook](README.md)

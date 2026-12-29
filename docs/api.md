# API tokens and integration cookbook

[Documentation home](README.md) · [Organizations and project roles](workspace.md#organizations-and-roles) · [Project subscriptions](workspace.md#projects-and-subscriptions) · [Notification Center](notifications.md)

Use the REST API to look up a CVE, synchronize a list of subscriptions, inspect project work, collect audit records or read scheduled reports. Start with a read-only token and one known record. A working API call and a successful email delivery are separate checks.

| I want to… | Start here |
| --- | --- |
| Connect a script, dashboard or service account | [Create and rotate a token](#create-and-rotate-a-token) |
| See which permission a client needs | [Scope guide](#scope-guide) |
| Run a request from a terminal | [First read-only request](#first-read-only-request) |
| Get a list of CVEs for a specific vendor, product, CWE or date | [Catalog and search](#catalog-and-search) |
| Compare the contents of two projects | [Organizations and projects](#organizations-and-projects) |
| Add one product without replacing other subscriptions | [Subscription walkthrough](#subscription-walkthrough) |
| Assign a CVE or update its status | [Project CVE tracker](#project-cve-tracker) |
| Check whether a workflow ran | [Notifications, automation and reports](#notifications-automation-and-reports) |
| Troubleshoot a missing route, blank API page or 403 | [Troubleshooting](#troubleshooting) |

## Where to connect

![Interactive API reference with v2 operations](images/docs.png)

Start with the exact external URL of your installation, for example `https://cve.example.org`. Replace the example hostname and organization and project names in these instructions. Use the certificate name that your client trusts. A server-only hostname such as `webserver` is meaningful inside the Docker network and may be unreachable from a workstation.

| Interface | Location | Use |
| --- | --- | --- |
| Interactive Swagger UI | `/api/v2/docs/` | Browse operations and schemas. **Try it out** uses your installation. A write request here can change real data. |
| Machine-readable OpenAPI schema | `/api/v2/schema/` | Generate a client or inspect the contract for this installation. Request `Accept: application/json` for JSON. |
| Current REST endpoints | `/api/v2/…` | Organization Bearer tokens, resource scopes, JSON data and structured errors. |
| Legacy REST endpoints | `/api/…` | Read-only compatibility interface. [See the route differences](#legacy-api-v1). |

Sign in to Nightwatch with an active account. Follow **API documentation** in the footer of a signed-in catalog page or open the Swagger URL in the same browser. The UI, its initialization script and the schema require your web session. An organization token by itself cannot open these pages. Anonymous requests return **403**. Reauthenticate after your session expires.

For an offline client generator, open `/api/v2/schema/?format=json` while signed in and save the response as a local file. Keep the saved schema within your team. Use **Authorize** in Swagger with a scoped organization token when calling data endpoints. Signing in to read the documentation grants no API data access by itself.

The two documentation URLs end with a slash. Most **data endpoints omit the trailing slash**. The schema declares `/api/v2` as its server path. If your client generator already includes that prefix, use `/cves` as the operation path.

The API covers the native catalog, organization, project, subscription, tracker, notification, automation, execution, audit and report resources below. Use the web console for [Smart CVE selection and AI Manager](selection-ai.md), asset reviews, organization-wide notification channels, analytics exports and backup requests. Their HTML forms have a different session and permission model.

## Create and rotate a token

![Organization API token management before creating a credential](images/tokens.png)

1. Sign in as an **Organization Owner or Admin**. Select the intended organization in the sidebar. Open **Settings → Organizations**, edit the organization and choose **Tokens**. The page path is `/org/{organization}/tokens`.
2. Under **New Token**, enter a distinct name such as `soc-catalog-reader`. Include the integration owner, operating environment and review date in the optional description. The limits are 100 characters for the name and 255 for the description.
3. Select **Read-only** for lookups. Leave only **Vulnerability catalog (read)** checked for the first example. Choose **Read-write** only when the integration performs approved changes. The form requires an explicit scope selection.
4. Choose **Create Token**. Copy the full token from the one-time display into your approved secret store. The token has a prefix, an identifier and a secret separated by dots. The identifier shown in administration is insufficient for authentication.
5. Send the complete token in the HTTP header `Authorization: Bearer <organization-token>`. Use one space after `Bearer`. Do not put credentials in the URL, source code, screenshots, issue tracker or request logs. API v2 uses organization tokens. An interactive login, SMTP credential, bot token or AI key cannot substitute for them.
6. Run the first read-only check below. Refresh the **Tokens** table and check **Last used**. Authentication updates this timestamp before the resource permission check. Also inspect the HTTP result to establish whether access succeeded.

**Rotation.** Create a replacement with the same or narrower permissions. Switch one integration at a time, repeat a known read and confirm the replacement's timestamp. On the old token row choose **Revoke** and confirm. The history records revocation. A revoked token cannot authenticate. If you lose the one-time value, create a replacement and revoke the inaccessible token. No expiry field appears in this form, so schedule a periodic review and include tokens in offboarding.

**Scope boundaries.** The token belongs to one organization. Selecting a project in the browser does not narrow the credential to that project. The deployed token form has no project allowlist. Check all projects in the organization before sharing a token with another team. Older tokens labeled **All scopes** have no resource restrictions within their access mode. Replace these with explicitly scoped credentials as appropriate.

## Scope guide

Both the access mode and resource permission matter. A read-only token cannot write. On a read-write token, a resource's write permission also satisfies that resource's read check. For example, `subscriptions:write` covers the subscriptions endpoint's GET and POST operations. Reading project CVEs separately requires `tracker:read`.

| Integration task | Read scope | Write scope |
| --- | --- | --- |
| Global CVEs, changes, products, vendors and weaknesses | `catalog:read` | No catalog writes |
| Inspect or rename the token's organization | `org:read` | `org:write` |
| List members, invite or remove eligible members | `members:read` | `members:write` |
| Inspect organization audit history | `audit_logs:read` | Read only |
| List projects, read their details, create or change projects | `projects:read` | `projects:write` |
| Read or modify explicit subscriptions | `subscriptions:read` | `subscriptions:write` |
| Inspect project CVEs, change tracker status or assignment | `tracker:read` | `tracker:write` |
| Native project notification destinations | `notifications:read` | `notifications:write` |
| Native project automations and execution results | `automations:read` | `automations:write` for configuration |
| Daily and weekly native project reports | `reports:read` | Read only |

For a script that already knows the organization and project names, grant only the needed endpoint scopes. A discovery client that lists organizations and projects first also needs `org:read` and `projects:read`. A subscription editor that checks product spelling against the catalog needs `catalog:read` as well. Project detail itself includes a subscriptions summary, so treat project read access as sensitive.

**Confirm the boundary with two reads.** With a new token limited to `catalog:read`, request `GET /api/v2/cves?page_size=1` and then `GET /api/v2/organizations`. Expect 200 on the first and 403 with `required_scope` set to `org:read` on the second. If both succeed, check for extra scopes or a legacy all-scopes token. This package sets `API_SCOPES_ENABLED = True` in [the base settings](../web/opencve/conf/base.py). An installation overriding that setting to false skips resource scope checks. Review that configuration before issuing more tokens.

## First read-only request

The Bash examples use curl with a header read from standard input. This avoids typing an actual secret into a command or including the expanded token in curl's argument list. Run the following in a private shell with command tracing disabled. The sample host is fictional.

```bash
BASE='https://cve.example.org'
API="$BASE/api/v2"
read -r -s -p 'OpenCVE organization token: ' OC_TOKEN
printf '\n'

opencve_request() {
  printf 'Authorization: Bearer %s\n' "$OC_TOKEN" |
    curl --silent --show-error --fail-with-body --max-time 30 \
      --header @- --header 'Accept: application/json' "$@"
}

opencve_request "$API/cves?page_size=1"
```

Only pass trusted URLs under your own API origin to this helper. It attaches your token to every call. Do not follow redirects to a new host with a credential header. Run `unset OC_TOKEN` and `unset -f opencve_request` when you finish the examples. On older curl versions without `--fail-with-body`, use `--fail` and check the response status separately.

**Expected result.** HTTP 200 returns an object with `count`, `next`, `previous` and `results`. A typical list item contains `created_at`, `updated_at`, `cve_id`, `description` and `title`. A new installation may return a valid empty page before the first import.

```json
{
  "count": 0,
  "next": null,
  "previous": null,
  "results": []
}
```

A paginated list defaults to 20 items per page. Set `page_size` up to 100 and use `page=2` to move forward. Stop when `next` is null. A single subscription document or detail record is returned directly. Avoid treating every response as a list.

### Windows PowerShell example

Use an interactive secure prompt with PowerShell 7 or later. This example only retrieves the first five catalog entries.

```powershell
$api = 'https://cve.example.org/api/v2'
$token = Read-Host 'OpenCVE organization token' -AsSecureString
try {
    $page = Invoke-RestMethod -Uri "$api/cves?page_size=5" -Method Get `
        -Authentication Bearer -Token $token -TimeoutSec 30
    $page.results | Select-Object cve_id, updated_at, title
}
finally {
    $token.Dispose()
    Remove-Variable token
}
```

## Catalog and search

All paths in this section follow `/api/v2` and require `catalog:read`. Braces are placeholders. Copy the exact identifiers from API responses, preserve case and URL-encode each variable path segment. A product name and a vendor name can be identical. Their position in the path determines the lookup.

| GET path | Result |
| --- | --- |
| `/cves` | List recent records. Use `q` for advanced search. |
| `/cves/{cve_id}` | One record with metrics, weaknesses and vendors. |
| `/cves/{cve_id}/changes` | Changes in reverse creation order, with change IDs and affected field types. |
| `/cves/{cve_id}/changes/{change_id}` | Change detail for that CVE. Copy the change UUID from the previous call. |
| `/vendors` and `/vendors/{vendor}` | Vendor directory and exact vendor details. |
| `/vendors/{vendor}/cves` | CVEs attached to the vendor. |
| `/vendors/{vendor}/products` and `/vendors/{vendor}/products/{product}` | Product directory and exact catalog name under the vendor. |
| `/vendors/{vendor}/products/{product}/cves` | CVEs matched by the exact vendor and product pair. |
| `/weaknesses` and `/weaknesses/{cwe_id}` | Weakness directory and details. Use an identifier such as `CWE-79`. |
| `/weaknesses/{cwe_id}/cves` | CVEs linked to that weakness. |

### Query examples

The `q` parameter uses the catalog's advanced query parser. Use `--data-urlencode` to preserve comparison operators, spaces and quoted phrases. Parentheses are useful where AND and OR appear together. The default limit is **five field conditions**.

```bash
opencve_request --get "$API/cves" \
  --data-urlencode 'q=vendor:microsoft AND cvss31>=9' \
  --data-urlencode 'page_size=20'

opencve_request --get "$API/cves" \
  --data-urlencode 'q=(vendor:cisco OR vendor:fortinet) AND kev:true'

opencve_request --get "$API/cves" \
  --data-urlencode 'q=updated<=7d AND epss>=0.10'
```

| Expression | Interpretation |
| --- | --- |
| `vendor:apache AND product:airflow` | Search both vendor and product text. Use the exact product endpoint to enforce the vendor–product pair. |
| `description:"security update"` | Contains the phrase. Substring searches in title and description need at least three characters. |
| `cwe:CWE-79` | Search weakness text. The dedicated weakness endpoint selects an exact catalog entry. |
| `cvss31>=9` | Specifically evaluates CVSS 3.1. The parser accepts integer comparison values for `cvss20`, `cvss30`, `cvss31` and `cvss40`. Different metric generations can have different coverage. |
| `epss>=0.10` | Probability at least 10%. Values above 1 through 100 are divided by 100. Use `0.01` for 1%, since `1` means 100%. |
| `kev:true` | Tests the KEV date field. Inspect the returned evidence before making a decision about a specific asset. |
| `created<=7d` | Created within the recent seven-day date window. Relative `<=` and `>=` use age semantics. |
| `updated>=2026-01-01` | Absolute date comparison using the stored update timestamp. |

For a detailed lookup, copy an ID already present on your installation. The following public record is an example and may be absent from a short-retention test database.

```bash
CVE_ID='CVE-2021-44228'
opencve_request --get "$API/cves/$CVE_ID" \
  --data-urlencode 'include=references,nvd_cpe_configurations'
opencve_request "$API/cves/$CVE_ID/changes"
```

The two optional fields come from the NVD data available on the server. An empty array indicates that this response contains no such entries. Check the [CVE source health](operations.md#cve-sources) before interpreting missing evidence. An unsupported `include` field produces a validation error.

### Polling without losing updates

For a scheduled read, query a bounded overlap window such as `updated<=2d`. Process all pages, deduplicate by CVE ID and update time, and save the last successful checkpoint after the full batch. A record can move to another page while imports run. On a network error, restart the overlap window and upsert previously seen rows. Use change IDs for an event history. Frequent consumers should add bounded delays between requests and avoid polling every record individually.

## Organizations and projects

The route tables below use two abbreviations. `O` stands for `/organizations/{organization}` and `P` stands for `/organizations/{organization}/projects/{project}`. Both follow `/api/v2`. Use **names** from the list results in these paths, even when the response also contains an ID. If someone renames a resource, update every client that uses the old path.

```bash
opencve_request "$API/organizations"
O="$API/organizations/northstar"
opencve_request "$O/projects"
P="$O/projects/lab"
opencve_request "$P"
```

| Method and path | What to expect |
| --- | --- |
| `GET /organizations` | The organization associated with the token. Another organization requires a separate token. |
| `GET O`, `PATCH O` | Inspect the organization or change its `name`. |
| `GET O/members` | List memberships. Use the membership ID from this list when addressing a member. |
| `POST O/members` | Invite a member with a body such as `{"email":"analyst@example.org","role":"member"}`. This can send an invitation. |
| `PATCH O/members/{id}`, `DELETE O/members/{id}` | Update or remove an eligible membership. The API restricts role writes to `member`. Use [organization administration](workspace.md#organizations-and-roles) for privileged roles. There is no single-member GET here. |
| `GET O/audit-logs` | Read organization events with their actor, timestamp, action, resource and changes. |
| `GET O/projects`, `POST O/projects` | List projects with subscription counts or create one with `name`, `description` and `active`. |
| `GET P`, `PATCH P`, `DELETE P` | Read project details, edit selected fields or delete a project. Use a PATCH with `{"active":false}` to pause a project you intend to keep. |

The project list can include inactive projects. Nested project resources require an active project. Check `active` before investigating a missing subscription list, tracker or report.

### Audit export

An auditor can filter events by `user` (actor ID or `system`), `resource`, numeric `action` and inclusive dates `date_from` and `date_to`. Inspect a short unfiltered page first to learn the resource names and action values in this installation. Invalid filters can be ignored, so verify the returned records before treating an export as evidence. Protect downloaded logs because they may identify people and internal projects.

```bash
opencve_request --get "$O/audit-logs" \
  --data-urlencode 'resource=projects.project' \
  --data-urlencode 'date_from=2026-01-01' \
  --data-urlencode 'date_to=2026-01-31'
```

See also [Inspect audit logs in the console](operations.md#audit-logs).

## Subscription walkthrough

For a read-only inventory, request `GET P/subscriptions` with `subscriptions:read`. It returns **one object** containing both whole-vendor and individual-product subscriptions. The following example tracks all Cisco products and two specific Apache products.

```json
{
  "vendors": ["cisco"],
  "products": {
    "apache": ["airflow", "log4j"]
  }
}
```

### Add a single product safely

1. Choose a dedicated active test project. Check that automations and outbound routes for this project are paused. An additional subscription can affect future notifications and reports. Confirm the organization and project names in `P`.
2. Use `catalog:read` and `subscriptions:read` to check the exact product spelling and the current list. Keep the original result in an approved location in case another operator changes it. If Apache is already a whole-vendor subscription, Airflow is already covered. If the explicit pair exists, skip the write and undo examples.

```bash
opencve_request "$API/vendors/apache/products/airflow"
opencve_request "$P/subscriptions"
```

3. To make the change, use a **Read-write** token with `subscriptions:write`. Re-run the private token prompt from [First read-only request](#first-read-only-request) to change credentials. The command below changes the selected project immediately.

```bash
opencve_request --request POST "$P/subscriptions" \
  --header 'Content-Type: application/json' \
  --data '{"vendor":"apache","product":"airflow"}'
```

4. Check for HTTP 200 and a list containing `airflow` under `products.apache`. Read `GET P/subscriptions` again and confirm that all unrelated entries are still present. A vendor-only POST such as `{"vendor":"cisco"}` subscribes the whole vendor. A blank product also selects the whole vendor. Reject empty product names in a product-only integration.
5. **Optional undo.** Only if you added this exact pair during the test, remove it with both query parameters. Compare the returned object to the original snapshot.

```bash
opencve_request --request DELETE --get "$P/subscriptions" \
  --data-urlencode 'vendor=apache' \
  --data-urlencode 'product=airflow'
```

Removing the product leaves any explicit vendor subscription intact. A DELETE with only `vendor` removes the whole-vendor entry and leaves individually subscribed products. Check both groups when a CVE still appears in the project.

### Replace a complete list

`PUT P/subscriptions` replaces **every** subscription. The body has the same shape as the GET result. Omitted `vendors` or `products` groups default to empty. Sending an incomplete document can remove an entire group. Use this method only for a complete inventory managed by a single writer.

Before replacing anything, read the current object, build both groups from the desired state, show the additions and removals to the operator and recheck the original immediately before the write. Stop if it changed. The service validates catalog entries and deduplicates the proposed list. Read back the saved state. If a timeout occurs, verify the state before retrying or restoring an earlier snapshot.

## Project CVE tracker

`GET P/cves` lists CVEs matching the project's current subscriptions. Use `tracker:read`. A global catalog result can be missing here when the project's vendor or product selections exclude it.

```bash
opencve_request --get "$P/cves" \
  --data-urlencode 'status=no_status' \
  --data-urlencode 'q=cvss31>=9'

opencve_request --get "$P/cves" \
  --data-urlencode 'assignee=analyst@example.org'
```

Pick a `cve_id` from this project's results. `GET P/cves/{cve_id}` returns its metrics and a nullable `tracker` with the current status, assignee and timestamps. A tracker can be absent until someone records a decision. `no_status` is a list filter for CVEs without a status.

With `tracker:write`, send only the fields you intend to change to `PATCH P/cves/{cve_id}`. An example request body for starting an investigation follows.

```json
{
  "status": "analysis_in_progress",
  "assignee": "analyst@example.org"
}
```

Use the email of an eligible active user who has joined this organization. Omitted fields keep their current values. Set `assignee` or `status` to JSON `null` to clear it. Valid status values are `to_evaluate`, `pending_review`, `analysis_in_progress`, `remediation_in_progress`, `evaluated`, `resolved`, `not_applicable` and `risk_accepted`. Re-read the same project and CVE after a change. Other projects may have a different decision on that CVE. Review asset-specific exceptions separately.

## Notifications, automation and reports

These endpoints manage the native [project notifications](workspace.md#project-notifications), [project automations](workspace.md#project-automations) and [execution history and reports](workspace.md#executions-and-reports). For SMTP relay settings, Telegram, Bale, delivery rules and review queues, use the separate [Notifications page](notifications.md).

| Resource after `P` | Methods | Purpose |
| --- | --- | --- |
| `/notifications` | GET, POST | List destinations or create one. |
| `/notifications/{notification_name}` | GET, PATCH, DELETE | Inspect, edit or remove a named destination. |
| `/automations` | GET, POST | List or create a project workflow. |
| `/automations/{automation_name}` | GET, PATCH, DELETE | Read its configuration, edit selected fields or remove the workflow. |
| `/automations/{automation_name}/executions` | GET | List runs of this workflow. |
| `/automations/{automation_name}/executions/{execution_id}` | GET | Inspect a run and its results. Copy the ID from the previous call. |
| `/reports` | GET | List project reports. Filter by `period_type=daily` or `period_type=weekly`. |
| `/reports/{report_id}` | GET | Read the report, included CVEs and any available `ai_summary`. |

**Destination behavior.** Supported native types are `email`, `slack` and `webhook`. Inspect `name`, `type`, `configuration`, `is_enabled` and `is_pending_email_confirmation`. Email creation initiates confirmation and delivery remains disabled until confirmation. Changing the email address requires a new confirmation. Other destination types can become active immediately. The destination type is fixed after creation. Treat destination configuration and execution results as confidential.

**Workflow behavior.** Use the [schema](#where-to-connect) for the nested `configuration` required to create an automation. For a missed alert, check that the project and destination are active, then inspect the relevant execution. A successful scheduled run and a confirmed receipt by the recipient are separate milestones. A report's summary can be null even when its CVEs are present.

```bash
opencve_request "$P/notifications"
opencve_request "$P/automations"
opencve_request "$P/reports?period_type=weekly"
```

## Legacy API v1

The compatibility API is **read-only**. Its prefix is `/api`, with no `v1` segment. Existing clients can use configured session or HTTP Basic authentication, or an organization token. Prefer a scoped token over credentials tied to a person's login. The legacy page size defaults to 10 and validation errors can have a different structure from v2.

| GET paths relative to `/api` | Organization token scope |
| --- | --- |
| `/cve`, `/cve/{cve_id}` | `catalog:read` |
| `/weaknesses`, `/weaknesses/{cwe_id}`, `/weaknesses/{cwe_id}/cve` | `catalog:read` |
| `/vendors`, `/vendors/{vendor}`, `/vendors/{vendor}/cve` | `catalog:read` |
| `/vendors/{vendor}/products`, `/vendors/{vendor}/products/{product}`, `/vendors/{vendor}/products/{product}/cve` | `catalog:read` |
| `/organizations`, `/organizations/{organization}` | `org:read` |
| `/organizations/{organization}/projects`, `/organizations/{organization}/projects/{project}`, `/organizations/{organization}/projects/{project}/cve` | `projects:read` |

When upgrading, account for singular `cve` versus plural `cves`, the new prefix and the separate `tracker:read` scope for project CVEs. Compare one known record, an empty result and a second page before switching a scheduled job.

## Troubleshooting

V2 usually returns an `error` object with a machine-readable `code` and explanatory `message`. Permission failures can name the required scope. For example, a project tracker client with a catalog-only token may receive the following response.

```json
{
  "error": {
    "code": "missing_scope",
    "message": "The token does not have the required scope for this operation.",
    "required_scope": "tracker:read"
  }
}
```

| Symptom | Next check |
| --- | --- |
| 400, `validation_error` | Inspect `details`, field names, JSON types, allowed status values, search syntax and query limits. Check exact vendor and product spelling. |
| 401, `not_authenticated` or `invalid_token` | Confirm the complete Bearer header reached the application and the token is still active. An API v2 client must supply the token even if the same browser is logged in. |
| 403, `missing_scope` | Compare `required_scope` with the resource table. Create a narrowly scoped replacement when access is approved. |
| 403, `read_only_token` | The operation changes data. Use a separate approved writer for changes. |
| 404, `not_found` | Check the version, slash, organization name, project name, active flag, subscription membership and ID. A token for another organization cannot access this path. |
| 405, method rejected | Check the route and verb. Use PATCH for ordinary edits. Full PUT replacement is supported on the subscriptions document. |
| 415, unsupported media type | Send JSON with `Content-Type: application/json`. Subscription DELETE uses query parameters. |
| HTML login page or proxy error | Inspect the external path and reverse proxy routing. Check the HTTP status and content type before parsing JSON. |
| 429 or temporary 5xx | Honor `Retry-After` when present. Back off and retry bounded reads. Confirm the saved state before repeating any write. See [service health](operations.md#services). |

### Swagger UI loads a blank page

Check `/api/v2/schema/?format=json` in the same signed-in browser. If you see 403, sign in again and check that the reverse proxy forwards session cookies on these routes. Keep all three documentation responses out of shared caches. An HTML response from `/api/v2/docs/` proves that the page shell was served. Rendering the controls also needs its static assets and JavaScript initializer. A browser content security policy can block that initializer. Check the browser console and network panel for blocked scripts or missing assets. Keep the policy in place and use the schema and terminal examples while diagnosing rendering.

Swagger authorization is configured without persistence. Reloading can clear it. Avoid entering privileged tokens in shared browser sessions or external schema viewers. For a support ticket, record the method, sanitized path, timestamp, status and error code. Remove credentials, recipient addresses and private configuration before sharing.

[Documentation home](README.md) · [Workspace guide](workspace.md) · [v2 route definitions](../web/opencve/api/v2/urls.py) · [Legacy routes](../web/opencve/urls.py)

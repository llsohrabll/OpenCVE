# Smart CVE selection and AI Manager

[Documentation home](README.md) · [Notifications](notifications.md) · [AI deployment reference](../AI-MANAGER.md) · [Persian system prompt](../web/dashboards/ai/prompt_fa.txt)

Use this guide to answer three questions. Which events matter to my projects? Which public records can go to the model? Which drafts may reach a recipient?

| I want to… | Go to | External effect |
| --- | --- | --- |
| Test a filter and estimate volume | [Smart CVE selection](#smart-cve-selection) | Reads the local catalog. |
| Configure the company model | [Connection](#connection) | Saving a connection stores settings. Checking contacts the provider. |
| Test a new translation or writing rule | [Prompt & preview](#prompt-and-preview) | A sample sends a fictional record and the real system prompt. |
| Preview a single CVE | [Inspect one CVE](#inspect-one-cve) | Inspection stays local. A separate button sends the record. |
| Summarize future matches | [Projects](#projects) | Starts automatic model calls for the scope you approve. |
| Compare an email with the evidence | [Persian intelligence](#persian-intelligence) | Opens private previews. |
| See what failed or which prompt ran | [Activity](#activity) | Reads the organization's run history. |
| Automate High and Critical email | [Notifications → Automation](notifications.md#automatic-ai-email) | Deliver validated AI summaries to a verified SMTP recipient with a dedicated rule. |
| Approve the fixed Persian wording or compare two models | [Output profiles](#output-profiles) | A comparison sends fictional examples to the model. It sends no notification. |
| Approve a message | [Notifications → Review](notifications.md#review) | Approval can queue delivery to one specific recipient. |

**For a first pilot**, pick one project with a narrow subscription. Run a seven-day preview, then a synthetic AI sample. Inspect one real record before enabling automatic drafts. Leave delivery rules off until you have a verified test recipient.

## Smart CVE selection

Interactive previews stop if they exceed 2,500 candidate CVEs or project matches, or 12,500 change records. If you see **Preview too large**, shorten the window or select fewer projects. Scheduled processing uses its own rules.

![Project selection overview and estimated workload](images/selection.png)

**Workspace → Smart CVE selection** opens `/selection/`. Start in the intended organization. The page lists projects you can access. Saving changes requires permission to manage project automations. A disabled project or one with no vendor or product subscriptions shows a paused reason.

A subscription identifies the vendor or product you follow. A selection rule decides which changes qualify. An AI enrollment permits model calls. A notification rule controls delivery. These are separate decisions. For example, an enabled selection works with factual alerts even if no AI connection exists.

### Compare projects without changing them

1. Open **Manage subscriptions** if you need to create a project, enable it or subscribe to a vendor or product. Return to this page after saving.
2. Use **Find a project** and the state filter. **Selected** includes both live modes. Use **Select visible** after filtering or **Clear all** to begin again.
3. Check one or more eligible projects. On the first visit, existing projects named **Vendors** and **Products** may be checked as examples. Their saved modes can still be **Off**.
4. Choose **Last 24 hours**, **Last 7 days** or **Last 30 days** and select **Run preview**. A check mark only includes a project in this comparison.
5. Read **Last successful sync**, the counts and the reasons below each CVE. Expand **More subscriptions** for additional matches. Click any CVE ID to open its catalog record. The comparison shows 20 unique CVEs per page.

The preview applies **current** subscriptions and risk scores to events from the selected window. It can include events before activation. It cannot reconstruct an old subscription list, estimate exactly what a recipient received or identify which versions are deployed on your machines.

| Result | Interpretation |
| --- | --- |
| Project matches | Candidate CVE and project pairs before the selected filters. |
| Skipped | Pairs excluded by scope, score, EPSS, KEV, missing details or a lack of selected events. Expand the reason list. |
| After filters | Pairs that qualified. |
| Overlaps removed | Extra qualifying pairs for CVEs that already appear in another selected project. |
| Unique CVEs | Distinct visible CVE records, each with its matching projects and triggering events. |

For example, 150 candidate pairs minus 90 skipped leaves 60 qualifying pairs. If 12 are overlaps, the list contains 48 CVEs. The rules for each recipient, the review queue and digest grouping determine how many messages will actually be sent.

### Edit one project

![Editing a single project selection policy](images/policy.png)

Choose **View rule** next to a project. Its URL is `/selection/<project-uuid>/`. The current mode appears beside the project name.

| Selection mode | Effect when saved |
| --- | --- |
| Off | Preserves the previously saved filters. Stops eligibility for future selection. Use Preview only to save experimental filters. |
| Preview only | Saves filters for local comparison. Project is excluded from ongoing selection. |
| Selected matches | Activates the filters for qualifying events from the save time onward. |
| All matches | Resets custom filters, includes unscored records and tracks all supported event types across subscriptions. |

In **Preview only** or **Selected matches**, select one or more events. **Any selected event** is sufficient when **all risk filters** also pass and a subscription matches.

| Event | When it qualifies |
| --- | --- |
| New publication | The catalog record's creation time falls in the window. |
| First subscription match | The local change history records a first match for a selected vendor or product. Merely adding a subscription does not replay old CVEs. |
| Added to CISA KEV | The known exploited vulnerabilities catalog records a new entry. The date alone is treated as midnight UTC. A recorded KEV addition in metric history can also supply the event. |
| CVSS threshold crossed | A score first reaches or rises across your configured minimum. With no minimum the boundaries are 4, 7 and 9. A change from 7.2 to 7.8 alone does not cross one of those boundaries. |
| Affected products or versions changed | A product enumeration (CPE) or vendor entry was added or removed in the local change history. |
| New patch or remediation reference | An added reference contains a recognized patch or remediation indicator. Validate the fix and fixed version with the vendor. |
| Withdrawn or rejected | The description changed to indicate a withdrawal or rejection. Delivery of corrections also depends on previous recipient history and current permissions. |

| Risk or scope control | How to use it |
| --- | --- |
| Minimum CVSS | Enter 0–10 with up to one decimal place, or leave empty. The display uses the first valid score in the order 3.1, 4.0, 3.0. |
| Include CVEs without a CVSS score | Allows a missing score past the CVSS test. A known score of zero still has to meet the minimum. EPSS and KEV rules still apply. |
| Minimum EPSS · % | Enter a percentage from 0 to 100, up to four decimal places. For 5% enter `5`. Any minimum, including zero, excludes records with unknown EPSS. |
| Known exploitation | Choose **Any KEV status**, **In CISA KEV** or **Outside CISA KEV**. This filter tests status. The event **Added to CISA KEV** tests a change during the chosen window. |
| Vendors and products | Search for subscriptions and check specific entries to include any of them. Leaving them all clear includes current and future subscriptions. Removed choices cannot match. A warning asks you to confirm a reset to all subscriptions when applicable. |

**Save the rule.** Select the preview period, choose **Preview and review**, compare the proposed mode and historical estimates, then **Save selection**. The review page shows at most the latest 20 records. A changed live policy starts a fresh activation time. Revisit AI enrollment and notification rules after a change. If the confirmation expires after 15 minutes or a subscription, permission or policy changed, reload and repeat the review.

**Bulk changes.** Run a comparison first, then expand **Change selection for the … previewed projects**. Verify the names on this panel. Choose **Use saved filters**, **Preview only** or **Turn off**, then **Review changes** and **Save selection**. Use saved filters activates each project's own filters. On a project with no previous rule those filters start broad. The action requires automation management access for every listed project.

### Two pilot recipes

**Reduce web platform noise.** In a project subscribed to PHP and other runtimes, limit the scope to the PHP product, choose **Preview only**, enable **New publication**, **CVSS threshold crossed** and **New patch or remediation reference**, set CVSS to `7`, clear the unscored option and leave EPSS blank. Compare seven and 30 days. A score of 7.1 passes on a selected event. A score of 6.9 fails even when a patch reference is added.

**Keep newly exploited records visible.** Use a separate project for the same subscriptions. Choose **Added to CISA KEV**, **In CISA KEV**, no CVSS or EPSS minimum, and include unscored CVEs. A newly listed record without a CVSS score can qualify here. Combining a high CVSS minimum with a KEV event in one rule could discard lower-scoring exploited records.

### If the preview is empty

- Check the active organization, project, subscriptions and time range. Check whether a specific scope still contains a subscribed product.
- Expand the skipped reasons. Remove an EPSS minimum for a second local comparison to see how much missing data excludes.
- Compare the CVE detail page with the event definition. A record that remains in KEV may have joined before the preview period.
- **Local change details were unavailable** means the local knowledge base could not substantiate all changes. Inspect feed freshness and the last catalog sync before widening the rule.
- Preview results alone do not backfill a new AI enrollment or delivery rule.

## AI Manager

Find **AI Manager** in the sidebar under **Settings** or open `/admin/ai-manager/`. You need an active staff superuser account with an accepted owner or admin membership in the selected organization. If the entry appears but the page is unavailable, check both sets of permissions and the active organization.

Each organization has its own endpoint, prompt versions, quota and history. The model connects through `ai-worker`. It can draft text. A separate notification worker rechecks recipient authorization. AI text requires human approval unless you have explicitly enabled [automatic High and Critical email](notifications.md#automatic-ai-email) or [stable alerts](notifications.md#stable-alerts).

### Connection

![Model connection settings and connectivity check](images/ai-connection.png)

Open `/admin/ai-manager/?tab=connection`. The connection requires an OpenAI-compatible HTTPS API using a Bearer token. Obtain the exact hostname or IP, port, API base path, model identifier and certificate information from the operator. Store the token through your approved secret process.

#### Approve the endpoint in Docker

A platform operator must first provide an exact destination allowlist in the installation's protected `.env`. The following addresses illustrate a private gateway. Substitute your approved addresses.

```dotenv
AI_DESTINATIONS="model.example.org:443/v1=10.4.0.8"
```

If the domain resolves to two approved IPs, include both entries. Each entry repeats the full name, port and path.

```dotenv
AI_DESTINATIONS="model.example.org:443/v1=10.4.0.8 model.example.org:443/v1=10.4.0.9"
```

The worker checks every DNS answer against the allowlist. If both domain and IP are entered in the form, the IP also has to be present in DNS. An IP-only connection such as `10.4.0.8:8443/v1=10.4.0.8` requires a certificate valid for that IP. Redirects, loopback and link-local addresses are rejected. The worker must have a route from Docker to the approved service.

For an internal certificate authority, install its public PEM chain in `docker/ai-trust/ca.crt`. Keep private keys outside this directory. New installations generate `AI_SECRET_KEY` during initialization. Protect the original key along with the database backup. Replacing a lost key makes existing credentials unreadable. See the [installation and upgrade procedure](../AI-MANAGER.md#prepare-a-destination).

After a destination or CA change, plan a brief restart from the Compose directory. Finish active calls before restarting. The existing images must already include AI Manager.

```sh
python3 deploy.py validate
docker compose up -d --no-deps --force-recreate webserver ai-worker
docker compose ps webserver ai-worker
```

#### Fill in Model connection

| Field | Example or rule |
| --- | --- |
| Connection name | `Security summaries`, up to 80 characters. |
| Domain | `model.example.org`, without a scheme, port or path. Enter a domain, an IP, or both. |
| IP address | `10.4.0.8`. Leave blank to use approved DNS answers. |
| HTTPS port | `443` by default, range 1–65535. |
| API base path | `/v1`. The worker adds `/models` or `/chat/completions`. Use the base path for the gateway. |
| Model or combo ID | The provider's exact request ID, for example `security-summary`. IDs cannot contain spaces. |
| Expected response model ID | Leave blank for the same ID. If an approved router always returns a different underlying ID, enter it exactly. A varying returned ID may fail validation. |
| Reasoning effort | **Provider default** omits the parameter. **None**, **Low**, **Medium** and **High** send explicit values. Choose only values the service supports. |
| Timeout in seconds | Default 30, range 5–220. Covers the chat response including streaming. Network and TLS establishment have separate short deadlines. |
| Unique CVEs per UTC day | Default 25, range 1–500. This controls unique CVE preview jobs, not exact provider charges. |
| API token / Replace token | Paste the token alone without a Bearer prefix, URL or spaces. Leave blank to retain an existing credential for unchanged destination settings. |

**Save connection** stages a new token and requires a fresh sample. Saving also pauses enabled drafting. Confirm the final URL shown on screen. For the example it ends with `/v1/chat/completions`.

#### Check, sample and enable

| Step | What goes out | What to look for |
| --- | --- | --- |
| **Check connectivity** | Authenticated model list request. | Approved destination, TCP connection, valid TLS certificate, API authorization and listed model. This does not test generation. |
| **Run sample** | Saved prompt and fictional record `CVE-2099-90001` for Example Gateway. | A complete validated Persian draft with the expected model ID. Check the version range and logging prerequisite in the sample. |
| **Enable for …** | Local permission change. | **Private previews enabled**. Project enrollment remains separate. |

Allow at least one minute between a check and a sample. If a gateway does not offer model listing, verify the chat route with a sample directly. A successful sample promotes a staged token. A malformed structured answer may cause one additional billable attempt. Run only one check or generation job per organization at a time.

The worker requests streaming with usage information. It reads server-sent events until completion, joins assistant content and validates the whole JSON object. A compatible single JSON completion also works. The UI shows progress without exposing partial model text. If a stream breaks, inspect **Activity** before requesting another call.

#### Rotate or revoke

1. Obtain a replacement token. Update the connection under **Replace token** and save.
2. Run a sample. If the old credential is still stored, **Discard replacement** lets you remove a failed candidate. Reverify the retained credential before enabling previews again.
3. Re-enable private previews and review project enrollment. Retire the obsolete token with the provider.
4. For a compromised key, revoke it with the provider and use **Revoke stored credentials → Revoke local access** to clear both local credentials. A request already delivered to the gateway cannot be recalled.

Changing the approved host, IP, port, path or associated allowlist can invalidate the saved credential binding. A change to the CA, allowlist or application key also requires a fresh check of the deployment settings.

### Prompt and preview

![Prompt editor and sample preview controls](images/ai-prompt.png)

Open **Prompt & preview** at `/admin/ai-manager/?tab=prompt`. The editor is available before the network connection is configured. The saved system message travels with every submitted CVE, so keep private details and credentials out of it.

1. Read the [built-in Persian prompt](../web/dashboards/ai/prompt_fa.txt) and **Inspect synthetic input**.
2. Edit the existing instructions, preserving the JSON schema. The prompt must contain 100–12,000 characters. Add a reason up to 240 characters and choose **Save new version**.
3. To take the new built-in wording, expand **Recommended Persian intelligence prompt** when offered and choose **Save as a new version**. Upgrading the code does not overwrite your saved version.
4. Run a sample and compare the answer with the cited evidence. Re-enable previews and confirm automatic drafting again as needed.
5. To roll back, open **Version history**, expand a prior version, enter a reason and select **Restore as new version**. The previous history remains available.

An example editorial instruction to append to the existing prompt is shown below. Keep all existing output rules.

> در صورت تأیید منبع، نوع آسیب‌پذیری، مؤلفهٔ آسیب‌پذیر و پیش‌نیازهای بهره‌برداری را دقیق بیان کن. اگر نسخهٔ اصلاح‌شده در مستندات مشخص نیست، این محدودیت را صریحاً اعلام کن.

| Output field | Check before approval |
| --- | --- |
| `cve_id`, `subject_fa` | Exact CVE ID and a Persian subject of up to 110 characters. A withdrawn record needs a subject beginning with «اصلاحیه». |
| `summary_fa`, `affected_fa`, `impact_fa` | State the technical issue, affected versions or conditions and likely impact supported by the evidence. |
| `analysis_fa` | Internal technical explanation. Required for automatic drafting. The default detailed prompt allows up to 120 words. |
| `actions_fa`, `uncertainties_fa` | Action and uncertainty arrays. The built-in detailed format uses one action and a combined email body limit of 160 words. |
| `chat_fa` | Standalone Persian text up to 450 characters for the bot preview. |
| `evidence_ids` | Cite the source IDs supplied with the record. The default detailed format needs five entries for summary, technical analysis, affected scope, impact and `actions_fa[0]`. |
| `review_required` | Boolean flag for uncertainty. A false value never authorizes delivery. |

The validator rejects unknown fields, mismatched identifiers, unsupported numbers, markup and links. Source validation reduces errors but cannot establish that every claim is correct. The application adds risk metrics, severity styling and official references.

### Inspect one CVE

1. In **Smart CVE selection**, find a CVE matching the project's current active rule in the last 30 days. The local comparison can include older events from before activation.
2. Under **Prompt & preview → Preview one public CVE**, choose the project and enter the CVE ID. Choose **Inspect locally**.
3. Check **Review outgoing data**, the exact model and endpoint, and the saved system message. Public fields can include the CVE ID, dates, scores, affected products, description, change information and available advisory excerpts. Internal assets, project names, recipient lists and reference URLs are excluded from the generated evidence object.
4. If authorized, choose **Send … to model** within ten minutes. The worker rechecks settings, permissions and evidence. This requests a private draft and can incur provider charges.
5. Open **Activity** or **Persian intelligence** to inspect the result. A previously completed draft for the same evidence may already be available there.

### Projects

![Project access to the configured model](images/ai-projects.png)

Open `/admin/ai-manager/?tab=projects` for **Automatic Persian drafts**. The page shows your accessible projects with subscription counts, selection summaries, enrollment states, recent scans, waiting matches and the last skipped record where available.

**Prerequisites.** Pass a sample containing `analysis_fa`. Enable private previews. Enable a subscribed project with **Selected matches** or **All matches**. A disabled project, missing subscriptions or an inactive policy prevents enrollment.

1. Expand **Review and enable for …**. Verify the project, model, destination, prompt version and remaining budget.
2. For all eligible matches, leave **Only generate drafts requested by active Notifications → Automation rules** clear. To restrict spending to AI actions in [Automation](notifications.md#automation), check it. In this restricted mode a basic Routing rule by itself cannot request an automatic draft.
3. Confirm authorization for the selected project and choose **Start automatic drafts** within 15 minutes. A project starts with new events only.
4. Check the scan status after the next catalog import. Eligible projects are normally checked every few minutes. The all-matches drafting queue gives KEV and critical CVEs higher priority. Related project matches can reuse a validated draft when their evidence is equivalent.
5. Use **Pause drafts** on one project or **Pause previews and automatic drafts** under Connection. Waiting project matches are discarded. Re-enrollment starts with new events. Review changed subscriptions, selection rules, prompt and endpoint before re-enabling.

A project flag controls generation only. **Dashboard only** in a notification rule does not prevent project-wide generation if the automation-only option is clear.

### Persian intelligence

![Evidence and Persian analysis workspace](images/ai-intelligence.png)

Open `/admin/ai-manager/?tab=intelligence`. Search **CVE ID** by the full identifier or prefix. **Recent drafts** shows up to 50 matching entries for current settings. Select one to review.

- Compare the CVE link, project, prompt version, score, technical assessment, impact and remediation. Expand **Source evidence and citations** to check each numbered source.
- Inspect **Message previews** for the HTML email, plain-text alternative and each bot. The long internal technical analysis stays in OpenCVE. The delivery worker supplies the recipient-specific unsubscribe link.
- **Evidence changed** means the old content is hidden. Reinspect the current record before requesting a fresh preview.
- Choose **Review assigned destinations** to open the corresponding [review queue](notifications.md#review). With no eligible route or reviewer there may be no deliverable item.

### Output profiles

Open `/admin/ai-manager/?tab=profiles`. **Stable Persian v1** is the wording used by [stable alerts](notifications.md#stable-alerts). The page lists 24 fictional examples with the exact text for email, Telegram, Bale and Element, including examples that must be withheld.

1. **Approve the wording.** Two different people read every example and choose **Approve wording**. Organization administrators and people who manage a project's notifications can review. Reviewers without AI Manager access open the page from **Notifications → Review** and see only the examples. Any **Reject** needs a reason and turns stable alerts off at once.
2. **Check the model.** Confirm the number of requests and choose **Start check**. The worker sends the examples three times, one request at a time and only when no other AI work is waiting. Each answer must lead to the approved decision and the approved text in all four layouts. Three differences stop the check. Provider charges apply.
3. **Activate.** Choose **Activate** after both steps pass. This sends nothing. Each destination still needs its own [rule](notifications.md#stable-alerts).

**Compare another model.** Enter its exact ID before you start the check. It uses the same approved address and token, and both models answer the same examples. That makes 144 results and 576 layout comparisons. If every result matches, **Use this model** changes the connection. Then run a sample, enable previews, activate the profile and confirm the project and rules again. To go back, compare and adopt the earlier model the same way.

**What ends an activation.** A changed connection, token, model or approved address. A new Nightwatch version with different wording, rules or layouts. A rejected wording or model check. Three wrong answers in a row. Messages that were already accepted stay in History, and nothing old is sent again after you reactivate.

The profile number covers the claim rules, the Persian wording, the email layout, the examples and their approved output. Developers see every difference with `python manage.py stable_outputs`. Adding `--accept` stores the new output and creates a new number, which needs two new approvals.

### Activity

![Run status and history](images/ai-activity.png)

Open `/admin/ai-manager/?tab=activity`. Check the daily budget, queue, draft count, catalog sync, last successful check and latest failure. The page lists up to 40 recent accessible entries, including configuration changes. **Inspect** shows the run ID, kind, status, actor, elapsed time, connection revision and prompt version. Expand **System prompt used for this run** for an exact historical comparison.

| State or symptom | Next action |
| --- | --- |
| Not configured / Verification required | Save an approved endpoint and token, then run a synthetic sample. |
| Ready · Previews off | Review the sample before enabling individual previews. |
| Queued or Running | Wait for the worker. Check `docker compose ps ai-worker` if progress stops. Interrupted runs can become held after five minutes. |
| Passed | Read the run kind. A passed connectivity test establishes model listing, a passed sample validates generation and a passed preview contains a private draft. |
| Held | Review output validation, source evidence or a possible worker interruption. Check provider activity before retrying. |
| Failed | Review the failed stage, correct configuration or capacity, then reverify. |
| Canceled | Check for changed projects, permissions, consent, evidence or connection revisions. Inspect again. |
| Cooling down | After three consecutive failures, calls pause for five minutes before a possible model-list recovery check. A new successful sample may still be required. |
| Daily limit reached | Budget resets at 00:00 UTC. Nonshared previews and stable alert checks are counted by unique CVE, including unsuccessful jobs. The same CVE has a separate three-attempt daily limit. Deferred automatic matches can wait until the next UTC day. Waiting matches expire after 30 days. |

### Troubleshoot connection stages

| Stage | What to check |
| --- | --- |
| Destination | Match the approved lowercase domain, base path, port and every resolved IP. A workstation's VPN does not automatically connect the Docker worker to the same network. |
| Network | Verify a permitted route from the worker and confirm the gateway listens on the approved HTTPS port. |
| TLS | Compare the certificate identity with the configured host or IP. Install the trusted public CA chain if required, then recreate the affected containers. |
| API and token | A 401 points to the token, 403 to scope, 404 to a route or model and 429 to rate limits. Check provider status and gateway deadlines for timeouts. |
| Model and Persian output | Compare the exact returned model ID. Confirm the service supports the requested streaming and reasoning options. Check for complete JSON, Persian text, evidence IDs and valid length limits. |

### Acceptance checklist

- [ ] A user with read access can compare projects. An unauthorized user cannot save a policy.
- [ ] Switching between one project and two explains overlaps in the preview counts.
- [ ] The sample uses the synthetic record. The saved endpoint, model, prompt version and output are visible.
- [ ] Inspecting a real record locally produces no AI job. A separately authorized preview creates an Activity entry.
- [ ] A project enrolled for automation requests only has an active AI action and reviewer before the first live event.
- [ ] Verify which destinations require individual review and which are authorized for [automatic AI email](notifications.md#automatic-ai-email). See [Notifications](notifications.md) for mailbox, bot and delivery checks.

For isolated regression testing, run the following from `web/` with a disposable PostgreSQL test database. The test suites use synthetic records and mocked provider responses.

```sh
python manage.py test dashboards.test_selection dashboards.test_ai dashboards.test_ai_streaming dashboards.test_intelligence dashboards.test_stable_language dashboards.test_stable_alerts
```

# Nightwatch · OpenCVE handbook

[Install](installation.md) · [Explore CVEs](research.md) · [Configure alerts](notifications.md) · [Check system health](operations.md) · [Find a page](routes.md) · [Verification record](verification.md)

Use the task directory below or open a chapter and press **Ctrl+F** or **⌘F**. For full-text search across chapters, extract the package and open `docs/index.html` in a browser. In the handbook-only download, open `index.html`. Press **/**, type a few words such as `anonymous SMTP`, `bot token` or `backup test`, then press **Enter** to jump to the first match. Use **In this chapter** for section links and **Print chapter** to save a PDF. Search runs on your computer. Repository source links need internet access.

The screenshots show the application with fictional accounts, CVEs, assets and delivery states. They illustrate the controls. Your totals, organization name, enabled options and permissions will differ. Open any screenshot at full size for small labels. Use an authorized test organization for the examples.

## Find a task

| Goal | Start in the product | Instructions |
| --- | --- | --- |
| Start Docker, choose feed storage, set DNS or recover after an upgrade | Host terminal | [Installation](installation.md) · [First administrator](installation.md#first-administrator) · [Rollback](installation.md#safe-upgrade-and-rollback) |
| Sign in, change a password, turn on MFA or switch theme | Login / Settings | [Accounts](workspace.md#sign-in-and-manage-an-account) · [Appearance](workspace.md#light-and-dark-themes) |
| Invite a colleague and restrict their access | Organizations → Members | [Roles](workspace.md#role-matrix) · [Project members](workspace.md#project-directory-and-members) |
| Chart Windows, Linux, services or web CVEs and inspect spikes | CVE feed | [Time and filters](research.md#review-a-shift-on-the-public-feed) · [Classification](research.md#classify-a-public-product-as-an-administrator) |
| Find a CVE, inspect affected versions or export results | CVE catalog | [Queries](research.md#cve-catalog-and-query-builder) · [Detail and history](research.md#read-a-cve-and-follow-its-revisions) |
| Identify a vendor, product or weakness | Vendors & products / Weaknesses | [Catalog identifiers](research.md#vendors-and-products) · [CWEs](research.md#weaknesses) |
| Save filters, tags and custom dashboard widgets | Workspace | [Views and tags](workspace.md#saved-views-and-tags) · [Dashboard](workspace.md#personal-dashboards-and-widgets) |
| Follow Microsoft, Cisco, Linux, PHP or React | Projects → Subscriptions | [Default lists](workspace.md#starter-subscriptions) · [Subscribe to one product](workspace.md#subscribe-to-a-single-product) |
| Inspect tracking, native automations or scheduled project reports | Projects → choose project | [Tracking](workspace.md#project-vulnerabilities-and-tracking) · [Automations](workspace.md#project-automations) · [Executions](workspace.md#executions-and-reports) |
| Import installed software and assess individual assets | Asset inventory → Needs attention | [CSV](triage.md#csv-fields) · [CycloneDX and SPDX](triage.md#cyclonedx-and-spdx) · [Decisions](triage.md#review-one-finding) |
| Tune a project policy without sending anything | Smart CVE selection | [Compare policies](selection-ai.md#smart-cve-selection) · [Pilot recipes](selection-ai.md#two-pilot-recipes) |
| Set the model IP, domain, token or model ID | AI Manager → Connection | [Connection test](selection-ai.md#connection) · [Troubleshooting](selection-ai.md#troubleshoot-connection-stages) |
| Change Persian email wording or limit model calls | AI Manager | [Prompt and preview](selection-ai.md#prompt-and-preview) · [Project scope](selection-ai.md#projects) · [Evidence](selection-ai.md#persian-intelligence) |
| Send company email without an AD account or with a password | Notifications → Channels | [Anonymous relay](notifications.md#anonymous-smtp-relay) · [Authenticated SMTP](notifications.md#authenticated-smtp) |
| Add a Telegram or Bale bot token and chat ID | Notifications → Channels | [Telegram and Bale](notifications.md#telegram-and-bale) · [Verify recipients](notifications.md#verify-a-recipient) |
| Approve a Persian alert and investigate delivery | Notifications | [Routing](notifications.md#routing) · [Automation](notifications.md#automation) · [Review](notifications.md#review) · [History](notifications.md#history) |
| Compare vendors, review KEV and estimate workload | Company insights | [Comparison](reports.md#compare-vendors) · [Known exploitation](reports.md#known-exploitation) · [Forecast](reports.md#forecast-alerts-and-review-work) |
| Prepare a management handout or spreadsheet | Analytics & reports | [Weekly report](reports.md#build-a-weekly-monitoring-report) · [Persian PDF and Excel](reports.md#export-a-persian-pdf-or-excel-workbook) |
| Check CPU, RAM, swap, storage, feeds, workers and channels | Administration → System health | [Overview](operations.md#system-health) · [Sources](operations.md#cve-sources) · [Jobs](operations.md#scheduled-jobs) · [Delivery checks](operations.md#notification-availability) |
| Trace a change or rehearse a restore | Settings | [Audit logs](operations.md#audit-logs) · [Backup and recovery](operations.md#backup-and-recovery) |
| Integrate a script or find an endpoint | Organization → Tokens | [API examples](api.md) · [Access scopes](api.md#scope-guide) · [Route directory](routes.md) |

## First shift walkthrough

1. **Operator** · Complete the [installation checks](installation.md#company-installation). In System health, compare the sample time, source status and latest successful import. Wait for data before using zero counts to make decisions.
2. **Project owner** · Create a small pilot project. Follow one product found in your local vendor directory. Use the vendor-wide subscription only if the team wants the vendor's full portfolio. Check **Project vulnerabilities** for a known matching record.
3. **Analyst** · Search the catalog for that product. Compare affected versions with a test asset. Use [the import examples](triage.md#first-import) to practice previewing changes. In **Needs attention**, check the evidence, assignee, deadline and reason for the next action.
4. **Team lead** · Preview a selection policy for the pilot. Compare its sample CVEs with the project list. A selection narrows what downstream workflows consider. Subscription coverage and decisions on a specific machine remain separate.
5. **Administrator** · Read the model's data boundary and prompt before running a sample. If external calls are outside the pilot, stop at the selection preview. Otherwise approve one project, use one verified test destination and [simulate a rule](notifications.md#run-a-local-simulation) before enabling it.
6. **Reviewer** · Check the evidence and Persian draft, recipient and channel. Approval can deliver a real message. Compare the recorded outcome with the recipient's copy, then use [reports](reports.md) and [audit logs](operations.md#audit-logs) to explain what happened.

## When something looks wrong

| Symptom | First comparison |
| --- | --- |
| Public feed and project counts disagree | Compare [publication windows](research.md) with the project's vendor and product scope. Check the active organization and date basis. |
| A promised fix still appears in the queue | Compare the actual package build and vendor advisory with the [matching evidence](triage.md#how-version-matching-works). Look for a distribution backport. |
| A subscribed CVE has no Persian draft | Compare [selection](selection-ai.md#if-the-preview-is-empty), approved AI projects, endpoint verification and [run history](selection-ai.md#activity). |
| Telegram works but Bale is silent | Check the separate Bale connection, verified chat and [route](notifications.md#routing). Review the delivery attempt before retrying. |
| The site opens but dates are stale | Compare [source checks](operations.md#cve-sources), scheduler heartbeat, completed jobs and ingestion time. A reachable service alone cannot prove a successful import. |
| An admin menu is missing | Compare the active organization, accepted role and [site permissions](workspace.md#site-administration). |
| A script returns 403 or 404 | Compare the token scope, organization, exact [path](routes.md) and [API version](api.md#troubleshooting). |

## Files to practice with

Use [assets.csv](examples/assets.csv), [components.cdx.json](examples/components.cdx.json) and [packages.spdx.json](examples/packages.spdx.json) with the [inventory walkthrough](triage.md). The samples use fictional deployments. Choose separate prefixes when testing independent systems. From GitHub, download the **Raw** file to preserve its contents.

See [verification and acceptance checks](verification.md) for what was exercised, which external tests remain installation-specific and how to rebuild this handbook.

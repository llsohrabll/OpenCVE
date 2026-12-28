# Workspace, accounts and project monitoring

[Documentation home](README.md) · [API and tokens](api.md) · [Notification Center](notifications.md) · [Smart CVE selection and AI](selection-ai.md)

This guide follows one example team. The organization is `Example-SOC`. Its analysts track Linux kernel CVEs in a project named `Web-Platform`. Replace these names with yours. In paths, `{org}` means the exact organization name, `{project}` means the exact project name and `{P}` stands for `/org/{org}/projects/{project}`. Keep trailing slashes where shown.

| I want to… | Start here |
| --- | --- |
| Provision an analyst or change a password | [Sign in and manage an account](#sign-in-and-manage-an-account) |
| Enable an authenticator app or recover access | [Two-factor authentication](#two-factor-authentication) |
| Invite a colleague and restrict their access | [Organizations and roles](#organizations-and-roles) |
| Customize the home dashboard | [Personal dashboards and widgets](#personal-dashboards-and-widgets) |
| Save reusable queries or label CVEs | [Saved views and tags](#saved-views-and-tags) |
| Follow a vendor or an exact product | [Projects and subscriptions](#projects-and-subscriptions) |
| Assign a CVE, discuss it or export a list | [Project vulnerabilities and tracking](#project-vulnerabilities-and-tracking) |
| Configure native email, Slack or a webhook | [Project notifications](#project-notifications) |
| Create a scheduled report or automatic assignment | [Project automations](#project-automations) |
| Find out why a rule fired | [Executions and reports](#executions-and-reports) |
| Operate the administrative interface | [Site administration](#site-administration) |
| Check a new team setup | [Acceptance walkthrough](#acceptance-walkthrough) |

## Sign in and manage an account

![Nightwatch sign-in form](images/login.png)

### Light and dark themes

Use **Toggle dark mode** in the header to change the appearance. The browser remembers the setting after navigation or a reload. Check the same browser profile when comparing screens. The email reader controls the final appearance of delivered mail.

![Public overview in the alternate theme](images/dark.png)

### Provisioning

1. On a new deployment, the operator runs `python3 deploy.py admin` from the package root to create the initial administrator. See the [installation guide](installation.md). Keep this account for administration.
2. Open `/login/` over HTTPS. Enter **Username or email** and **Password**. The eye button reveals the password on screen. Complete any two-factor challenge. A signed-in visit to `/` opens your dashboard when you have an organization. Visitors see the public feed.
3. For a colleague, provision an active account under **Administration → Users** with a unique email address. Select only the permissions needed. An analyst normally needs neither staff nor superuser status. Confirm the account's email verification state before onboarding. The package requires email verification and disables public signup.
4. Invite that account to the correct organization. Ask the user to accept the invitation, then assign a project role if needed. A newly created user account alone grants no project access.

**Locked out?** Public password reset is disabled. After checking identity, an authorized administrator can change the user's password in **Administration → Users**. The Docker host operator can also run `docker compose exec webserver python manage.py changepassword USERNAME` interactively. Do not put a password in the command, issue tracker or chat. A password change and a lost authenticator are separate recovery tasks.

If the regular login form reports an unverified email, confirm that address through the account message or ask the administrator to verify identity and review the email-address record. Account messages use the deployment mail settings. A green SMTP check in the custom Notifications Center only validates that separate channel.

### Profile and session pages

![Account and profile controls](images/profile.png)

Open **Settings → Profile**. The settings tabs have their own addresses.

| Page | Path | Purpose |
| --- | --- | --- |
| Profile | `/settings/profile/` | Edit first and last name, then **Save**. This does not rename the login. |
| Email | `/settings/email/` | Request a change of login email. Follow the confirmation message sent to the new address. Use the same mailbox when coordinating invitations. |
| Password | `/settings/password/` | Enter the current password and the new password twice. The account library also offers change or set-password screens according to account state. |
| 2FA | `/settings/2fa/` | Review the authenticator and recovery codes. |
| Social Auth | `/settings/social` | Inspect linked social accounts where a provider is configured. The presence of the tab does not establish a corporate identity connection. Keep a working login before disconnecting a provider. |
| Account | `/settings/account/` | Begin account deletion. Review the confirmation at `/settings/account/delete`. Transfer ownership of every organization before deleting a user account. |
| Tags | `/settings/tags/` | Manage personal labels. |
| Sign out | `/settings/logout/` | Complete the sign-out confirmation. On a shared computer, close remaining tabs and take any exported files with you. |

Email confirmation, verification sent, inactive account, login code and reauthentication screens appear during the relevant flow. Open a confirmation link from the latest message. The package sets a seven-day confirmation window for account email. That window does not describe project notification tokens or the six-digit Notifications Center verification code.

### Two-factor authentication

1. In **Profile → 2FA**, choose **Activate** under the authenticator app. Reauthenticate if prompted. The activation form is at `/settings/2fa/totp/activate/`.
2. Scan the QR code in a time-based authenticator, or enter the displayed secret manually. Enter a fresh code and activate. Treat the QR code and secret as credentials.
3. In **Recovery Codes**, use **Generate** if necessary, then **View** and **Download codes**. Store them separately from the password and authenticator. Generating a replacement set invalidates the old set.
4. Verify a login in a separate browser session while the original session remains available. If codes fail, check clock synchronization on the phone and server. An unused recovery code can restore access when the phone is unavailable.
5. For planned replacement, review **Deactivate** at `/settings/2fa/totp/deactivate/` and immediately enroll the new device. Check the recovery codes again.

A different authorized superuser can open **Administration → Users → affected user → Disable MFA** after an identity check. The confirmation removes authenticators and obsolete recovery codes. This action is unavailable on the administrator's own user record. Have the user re-enroll and test 2FA before closing the support request.

## Organizations and roles

![Organization switcher and membership](images/organization.png)

### First visit

Open `/onboarding/` when you have no current organization. Accept a pending invitation if the team has already been created. To start a new team, enter an organization and first project, choose up to five initial vendor or product subscriptions and review the optional email step. The search uses the imported catalog. Wait for the first successful import if it is empty.

The optional email step configures a native project email notification and the **Recently published CVEs** automation on your own first project. The rule uses the CVE entering the project and the configured CVSS version and minimum. Delivery waits for email confirmation. Leave that step off if you plan to use the [Notifications Center](notifications.md) or have no working deployment SMTP relay.

Choose **Settings → Organizations** (`/org/`) to create another organization at `/org/add`, review invitations or manage a team. Creation gives the creator the Owner role. Both onboarding and normal organization creation add missing starter projects. Use the **Organization** selector above the sidebar to switch. Check this selector before changing subscriptions, inviting people or exporting data.

### Role matrix

| Role | What it grants |
| --- | --- |
| Organization Owner | Manage organization settings, ownership and members, view organization audit history, manage API tokens, create or delete projects, administer every project and delete the organization. |
| Organization Admin | View organization settings, manage ordinary members and tokens, create or delete projects and administer every project. Organization editing, organization deletion and the built-in audit permission are reserved for the Owner in the default role matrix. |
| Organization Member | Work within the organization and access projects granted explicitly. Acceptance of an invitation does not automatically grant all projects. |
| Project Viewer | Read project resources including member list, subscriptions, vulnerabilities, reports, automation and notification metadata. Can export project CVEs. Treat that export capability as data access when assigning the role. |
| Project Contributor | Viewer capabilities plus tracker assignment, status changes and discussion. |
| Project Admin | Contributor capabilities plus project editing, project membership, subscription, automation and notification management. Organization-level project deletion remains a separate permission. |

An organization Owner or Admin inherits Project Admin privileges even when missing from the explicit project member list. Grants combine. Adding a lower direct role cannot restrict inherited access. Site staff and superuser flags govern administration separately. Some custom features check both site privileges and an active organization role.

### Manage an existing team

![Organization members and roles](images/members.png)

| Screen | Path | Procedure |
| --- | --- | --- |
| General | `/org/{org}` | Choose **Edit** from Organizations. Only an authorized owner can rename the organization. Update saved paths and API clients afterward. |
| Members | `/org/{org}/members` | Enter an existing account's email, select a role and use **Add**. Review invited or pending-signup state. A joined member can then be added to individual projects. |
| Role change or removal | Members row actions | Owners can manage other members, including privileged roles. Admins can manage ordinary members. Keep at least one joined owner. Have another owner handle transfers and confirm access before the previous owner leaves. |
| Invitation | Organizations or onboarding → **Accept Invitation** | Sign in as the invited account. The dedicated invitation address includes a private key. Never publish this link. If an unknown address is shown as pending signup, have the operator provision that account first because open registration is off. |
| Tokens | `/org/{org}/tokens` | Create explicitly scoped integration tokens and review last use. Follow the [API guide](api.md) to rotate and revoke them. |
| Audit logs | `/org/{org}/audit-logs` | Inspect organization changes by user, resource, action and date. **Settings → Audit logs** adds the [operations journal and retention controls](operations.md). |
| Delete | `/org/{org}/delete` | Review the exact organization and dependencies before confirming. Deletion affects its projects and associated data. Export required evidence and verify recovery first. |

**Example access review.** Add a new colleague as an organization Member, accept the invitation, then use **Projects → Web-Platform → Members** to assign Contributor. Verify they can assign and comment on Web-Platform CVEs, see no other restricted projects and cannot edit subscriptions. When they leave, remove access, reassign open work, and review integration tokens and notification destinations independently.

## Personal dashboards and widgets

![A personal dashboard in the Console layout](images/dashboard.png)

Open **Workspace → Dashboard** at `/`. Layouts belong to one user and one organization. The first visit creates a default dashboard. The dashboard inside a particular project has different content.

1. Use the add control beside the dashboard tabs to create a dashboard. Rename the new tab from its menu, for example **Morning review**. Select **Set as default** to make it the opening dashboard.
2. Choose **Add Widget** and add a widget. Use its configuration control to choose a project, saved view, assignee or status when supported. Save the widget settings.
3. Drag and resize tiles on the grid. Changes save automatically. Wait for the save and reopen the dashboard to confirm the layout. Switching organizations changes the set of dashboards.
4. Remove a tile to simplify the layout. Deleting a dashboard requires confirmation. You cannot delete the final dashboard. If you delete the default and another exists, a remaining dashboard becomes the default.

| Widget | Useful question |
| --- | --- |
| CVEs Activity | What changed recently across my accessible projects? |
| Views | Which saved searches can I open? |
| CVEs by View | What matches my saved **High KEV** query? |
| CVEs by Project | What is in Web-Platform's current scope? |
| Tags | Which personal labels have I created? |
| Projects | Which projects can I open in this organization? |
| Last Reports | Which native automation reports were created recently? |
| My Assigned CVEs | Which tracked vulnerabilities are assigned to me? |
| CVEs by Assignment | Which items belong to a selected project, assignee or status? |

If a widget becomes empty, open its corresponding project or saved view directly. Confirm the organization, current project membership, active state and queries. A widget based on a deleted view needs another selection.

## Saved views and tags

![Saved queries for the current organization](images/views.png)

A **saved view** stores a query and updates as the catalog changes. A **tag** marks records you choose. A **subscription** sets project scope. Creating a saved view or tag alone does not subscribe a project or trigger notifications.

- Open **Workspace → Saved views** at `/org/{org}/views/`. Select **New view** or use **Save** from the CVE catalog. Give the search a clear name, enter a valid query such as `kev:true AND cvss31>=8`, and choose privacy. Open the saved view and compare the results with the original catalog search.
- **Private** belongs to the current user within the organization. **Public** is shared with the organization. Other organization members can edit or delete shared views. Use a private draft first. Privacy is fixed after creation. Create a separate view to change who sees it.
- Edit or remove an existing view from its row. Paths end in `/views/{view-id}/edit/` or `/delete/`. Before removal, check any CVEs by View widgets and project filters that depend on the query.
- Under **Settings → Tags**, use **Create a new tag** at `/settings/tags/add`. Set name, description and color, then apply the label on a CVE. Use **View CVE** on the Tags page to see labeled records. Edit or delete the tag via its row. Personal tags do not establish team-wide remediation status.

![Tag colors and personal label management](images/tags.png)

## Projects and subscriptions

![Projects in a training organization](images/projects.png)

### Project directory and members

![A project's members and permissions](images/project-members.png)

Go to **Workspace → Projects** (`/org/{org}/projects/`). The **My projects** shortcut lists accessible active projects. Choose **New project** (`/org/{org}/projects/add`) and enter a name, optional description and **Active** status. For organization and project names, use up to 100 ASCII letters, numbers or hyphens. Use unique names and avoid reserved route names such as `add`. Keep their spelling and case consistent.

| Project page | Path | What to look for |
| --- | --- | --- |
| Dashboard | `{P}` | Activity feed, new and changed CVEs, tracking status breakdown, top assignees, subscriptions and latest reports. |
| Edit | `{P}/edit` | Change the description, active state or name. Renaming changes the project's URL. Update bookmarks and API clients. |
| Members | `{P}/members` | Select a joined organization member, choose the project role and click **Add**. Use the row controls to update a role or confirm removal. Inherited access is separate. |
| Subscriptions | `{P}/subscriptions` | Review vendor and product lists. Open **Manage subscriptions** to change coverage. |
| Vulnerabilities | `{P}/vulnerabilities` | Filter and export the current in-scope CVEs, assign analysts and track decisions. |
| Automations | `{P}/automations` | Configure event-driven hourly alerts and daily or weekly reports. |
| Notifications | `{P}/notifications` | Configure native destination records for automation actions. |
| Reports | `{P}/reports` | Browse generated reports by period and open their details. |
| Delete | `{P}/delete` | Confirm permanent deletion. Review dependent integrations, reports and evidence first. To suspend a project, disable it in **Edit** and review any pending external work separately. |

**An owner is missing from the assignee dropdown.** Tracker assignment requires an explicit **Contributor** or **Project Admin** membership on that project. This applies even to organization owners and admins who can otherwise administer the project. Add the user on the Members page and reload the tracker.

### Starter subscriptions

![Project overview for the Products watchlist](images/project.png)

- **Vendors** covers broad vendor records including Microsoft, Linux, Cisco and Fortinet. It can produce many matches.
- **Products** follows specific vendor and product pairs including IIS, PHP, React, OpenSSL, Kubernetes and Linux kernel. Some software has several aliases in the catalog.
- For an older organization, an Owner or Admin can choose **Add Vendors and Products with subscriptions** in Projects. The label lists the missing projects. The action skips existing names case-insensitively and preserves their subscriptions. If an existing Products project has been emptied, edit its subscriptions directly.
- See the [complete starter lists](../web/projects/services/defaults.py). Starter subscriptions do not authorize mail, chat or automatic AI processing.

### Subscribe to a single product

![Vendor and product subscriptions](images/subscriptions.png)

1. Open **Research → Vendors & products** at `/vendors/`. Search for `linux_kernel` and check its vendor is `linux`. Search for `microsoft` instead to see the broader vendor option.
2. Open the subscription dialog for the chosen catalog entry. Select **Subscribe** for **Web-Platform**. The project must be active and you must have subscription management rights.
3. Return to **Projects → Web-Platform → Subscriptions**. Verify that Linux kernel is under **Products**. Check **Vulnerabilities** for matching records. Compare a CVE's affected vendor and product labels with the exact catalog entry.
4. To narrow an existing broad subscription, add the required products first. Use **Manage subscriptions** on the vendor row and unsubscribe the same project from the full vendor. Recheck both lists.

A project matches a CVE when at least one of its subscribed vendor or vendor/product keys occurs in the CVE data. Adding a product to a project already subscribed to the entire vendor does not narrow the existing coverage. If you remove a subscription, another match can keep that CVE in scope. A matching product is a reason to check affected versions and actual inventory. It does not establish exposure by itself.

## Project vulnerabilities and tracking

![Vulnerabilities matching a project's subscriptions](images/project-cves.png)

1. Open **Vulnerabilities**. Set **Status → No status** to include CVEs without a tracker or a recorded status. You can select multiple statuses. Filter by **Assignee**, load a saved **View** or type an advanced **Query** such as `kev:true AND cvss31>=8`. Select **Filter**. **Clear** restores the project list.
2. Check any query validation message before using the result count. Invalid queries can leave the underlying project list visible. A query only narrows the subscription scope.
3. Check the CVE detail in the correct project context. Record the responsible analyst and choose a status. Use comments and replies for evidence, owners, review dates and ticket references. Authors can edit or delete their own comments. Keep credentials and sensitive payloads out of free text.
4. Refresh and filter by the assignee and status to verify the change. Check another project separately when the same CVE appears there. The native tracker is project-specific. Asset inventory reviews can have separate decisions per asset.
5. Choose **Export CSV** at `{P}/vulnerabilities/export/csv`. The export follows the filters across pages and allows up to 10,000 CVEs. Narrow the search before retrying an oversized export. Confirm whether the exported columns meet your reporting needs before distributing it.

| Status | Example team convention |
| --- | --- |
| No status | Newly matched record awaiting intake. |
| To evaluate | Analyst and technology owner identified. |
| Pending review | Waiting for evidence or a second reviewer. |
| Analysis in progress | Verifying versions, configuration and reachability. |
| Remediation in progress | Approved patch or mitigation underway. |
| Evaluated | Technical assessment complete, decision recorded. |
| Resolved | Evidence confirms remediation or removal. |
| Not applicable | Affected code, version or relevant configuration is absent. Record why. |
| Risk accepted | Named approver accepted remaining risk. Record the review date. |

These are available labels. The example workflow does not enforce a fixed transition order.

## Project notifications

![Native project notification settings](images/project-notices.png)

There are two independent delivery systems. Choose one for each audience unless duplicate delivery is deliberate.

| Need | Use |
| --- | --- |
| Native project alerts or generated report links through email, Slack or an HTTP webhook | **Projects → project → Notifications**, then attach the destination to a **project automation**. |
| Anonymous relay setup in the browser, Telegram, Bale, reviewed Persian summaries, routing and digests | [Settings → Notifications](notifications.md). This center has separate connections, verification and rules. |
| Organization invitations, account mail or native project email | [Deployment SMTP settings](../README.md#legacy-email-notifications). Check the web and Airflow services use the intended relay. |

### Create and verify a native destination

1. In `{P}/notifications`, choose **New Notification**. Select **Email**, **Webhook** or **Slack**. Give the destination a unique descriptive name such as **Web Platform Test**. Use letters, numbers, spaces, hyphens or underscores.
2. Enter the fields below. The **Try** control makes a real test request or sends an email without saving. Only use an approved test destination. For a webhook or Slack, inspect the displayed HTTP status and permitted request and response data. Treat that screen as sensitive.
3. Select **Save** and inspect the row status. **Pending validation** requires the recipient to open the confirmation link. **Disabled** prevents normal use. **Enabled** allows automation actions to use the destination.
4. Open **Automations** and select that destination in a **Send notification** action. A saved destination alone has no event trigger.

| Type | Fields and example | Verification |
| --- | --- | --- |
| Email | Recipient mailbox such as `soc-test@example.org`. Use a real internal test mailbox when testing. | A saved address receives a confirmation link. Changing it requires confirmation again. Open the edit page to resend a pending confirmation. |
| Webhook | Approved public HTTPS endpoint and optional JSON object for headers, such as `{"X-Source":"OpenCVE"}`. Use string keys and values. | The endpoint must pass outbound destination validation. Test with the receiving team and verify the expected request arrived. |
| Slack | Approved Slack incoming webhook URL for a designated channel. Treat the URL as a secret. | Send a test only to a channel where you have permission. Check the channel and the HTTP result. |

The editor uses `{P}/notifications/{name}`. If you need a different channel type, create a new destination and recheck all actions before retiring the old one. A native email confirmation at `/notifications/confirm/{token}/` activates that subscription. The native unsubscribe page at `/notifications/unsubscribe/{token}/` asks for confirmation before disabling the corresponding destination. A previously used link may already be invalid. Check the named project and its notification row. Custom center messages have their own stop link.

## Project automations

![Project automation management](images/automations.png)

In **Projects → project → Automations**, choose **New Automation**. Select the workflow by the desired outcome.

| Type | Timing | Available actions |
| --- | --- | --- |
| Alert | The hourly workflow evaluates new and changed CVEs in the collection window. | Send a project notification, assign a user, change tracker status. |
| Report | Collect matching CVEs over a full day or week, then run at the scheduled time. | Generate a report and optionally notify recipients. Report rules cannot assign users or change tracker status. |

The creation paths end in `/automations/add/alert/` and `/automations/add/report/`. Starting templates include recently published CVEs, high-severity KEV, critical CVEs, new CVE auto-triage, weekly security summary and weekly KEV. Choose **Custom automation** or **Custom report** for a blank configuration. Always inspect the generated events, conditions and actions before enabling a template.

### Example A · Queue new high-impact CVEs for triage

1. Start a custom **Alert**. Name it **High intake**. Keep it disabled during review.
2. Under **WHEN**, choose **A CVE enters this project**. Multiple selected events are alternatives. Other events include CVSS and EPSS increases or decreases, entry into CISA KEV, newly affected vendor or product, description or title changes, new references and new weaknesses.
3. Under **IF**, add **CVSS v3.1 ≥ 8** and **CVE is unassigned**. Conditions in one group must all match. To include unassigned KEV records regardless of score, add an **OR** group containing both **CVE is listed in CISA KEV** and **CVE is unassigned**. A condition repeated in only the first group cannot restrict the second.
4. Under **THEN**, assign a designated contributor and change status to **To evaluate**. At most one assignment and one status change can appear in the same rule. A notification action must reference a destination in this project. Save.
5. Inspect the flow on **Overview** before enabling it. Check the next eligible event and **Executions**. A CVE already in scope may need an additional event such as **CVSS score increases** or **CVE is added to KEV** to qualify on a later update.

Additional filters include EPSS threshold, vendor, product, publication age and tracker status. CVSS thresholds use a 0–10 scale. The API stores EPSS as a probability, so 0.1 represents 10%. A publication-age filter uses whole days. The rule editor groups conditions as an OR of AND groups, without arbitrary deeper nesting.

### Example B · Weekly report without sending mail

1. Choose **New Report Automation** from **Reports**, or select **Report** from **New Automation**. Name it **Monday digest**.
2. Under **Schedule**, choose **Weekly**, a valid IANA timezone such as `Asia/Tehran`, **Monday** and **09:00**. Schedule at a full hour. Record the selected timezone when communicating the reporting window.
3. Leave optional filters empty for all in-scope records, or narrow them to a documented threshold. Keep report generation enabled. Omit delivery actions for the first run.
4. Save and enable only when ready. The Monday run covers the seven preceding complete local days, ending Sunday. Daily reports cover the preceding complete day. Review the report before adding a delivery action.

## Executions and reports

![Native project reports](images/reports.png)

Open `{P}/automations/{name}`. **Overview** gives enabled state, creation and modification dates, last execution, flow and recent activity. **Configuration** opens the rule editor at `/configuration`. **Executions** opens `/executions` with run time, window, match count and action results. Use the execution detail or drawer for the run UUID.

- **Impact summary** can show severity distribution, highest and average score, EPSS, known exploitation and leading vendors and products.
- **Results** separates successes, skipped actions and failures. Inspect each action. A report can be created even if its delivery requires attention. Confirm receipt before attempting a second send.
- **CVEs** lists the matched IDs, scores, KEV and affected technology. Use this evidence to reproduce why the rule selected an item.
- If the automation shows **Never**, check enabled state, active project, scheduling timezone, complete window and Airflow health. If it ran but did not match, inspect subscriptions, event types and both condition groups. If an action failed, check the exact destination, pending confirmation and explicit project member role.
- Disable a rule while investigating. **Delete** permanently removes the automation and configuration. Retain needed evidence and review dependencies beforehand.

**Reports** at `{P}/reports` filters daily and weekly results. Open `{P}/reports/{report-id}` for the originating automation, period boundaries, timezone, schedule, CVEs, affected software and added or removed values. When available, a summary appears in the report. An absent summary does not indicate failure of the separate [AI Manager](selection-ai.md). Native reports are generated by report automations. **Company insights → Analytics & reports** provides separate interactive metrics and exports.

## Site administration

![Django site administration home](images/admin.png)

Open **Settings → Administration** at `/admin/` using an authorized staff account. The application sidebar shows this shortcut to superusers. The available sections depend on the account's permissions and installed applications.

| Area | Operator use |
| --- | --- |
| Users and email addresses | Create accounts, confirm identity, inspect active and staff flags, review email verification, change passwords, and handle another user's lost MFA device. Test routine workflows with a non-staff account. |
| Organizations and memberships | Inspect related records. Prefer the normal Organizations screens for membership changes so the invitation workflow and role checks run. |
| Catalog models and changes | Inspect imported CVEs, vendors, products, weaknesses and change history. Their registered administration screens are read-only. Investigate feed freshness before treating missing data as a dashboard problem. |
| Dashboards and automations | Inspect saved layouts and rule records. Configure user dashboards and project workflows through the normal application screens. |
| Audit entries | Investigate a change in context. Record the event ID, organization and timestamp. Use [Audit logs](operations.md) for filtered operations history. |
| Operational pages | **System health**, **Classification rules**, **AI Manager**, **Notifications** and **Backup & recovery** have separate access checks. Verify the selected organization and assigned role when a link is hidden. |

## Acceptance walkthrough

Use an isolated team, synthetic labels and an approved test address. Record the observed result for each step. This checklist describes a procedure, not a claim that external delivery has occurred.

| Step | Expected result | If it differs |
| --- | --- | --- |
| Sign in as an ordinary joined contributor | The intended organization and explicitly granted project appear. | Check invitation acceptance, current organization and project role. |
| Subscribe the active project to an existing product as a Project Admin | The product appears under Subscriptions. Matching CVEs appear when catalog data exists. | Check the vendor/product identity and feed freshness. |
| Save a private view, add **CVEs by View** and reload | Dashboard settings persist for that user and organization. | Reopen the saved query and check widget configuration. |
| Set **Pending review**, assign a contributor and create a comment | The same project and status filters return the CVE. | Check explicit project roles, current subscription scope and author. |
| Create a scheduled report without delivery | A completed eligible run produces a report visible under **Reports**. | Check Airflow, window, filters, frequency and timezone. |
| Verify destination and enable one approved test action | The execution records a result. The recipient confirms delivery separately. | Check the appropriate SMTP configuration, approval and monitoring history. |
| Review the project as Viewer | Reading and export work. Management and tracker edits are unavailable. | Examine inherited organization privileges before changing project grants. |

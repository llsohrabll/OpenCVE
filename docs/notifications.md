# Notifications Center

[Documentation home](README.md) · [Smart CVE selection and AI Manager](selection-ai.md) · [Channel deployment reference](../NOTIFICATIONS.md) · [Audit and recovery](../RECOVERY.md)

Open **Settings → Notifications** in the correct organization. The address is `/org/<organization>/notifications/`. The shortcut `/admin/notifications/` redirects to the current organization's Channels tab.

| Task | Where to start |
| --- | --- |
| Send company mail without an AD account | [Anonymous SMTP relay](#anonymous-smtp-relay) |
| Use an SMTP username and password | [Authenticated SMTP](#authenticated-smtp) |
| Connect a Telegram or Bale bot | [Telegram and Bale](#telegram-and-bale) |
| Send encrypted alerts to an Element room | [Element · Matrix](#element--matrix) |
| Test a single address or chat | [Verify a recipient](#verify-a-recipient) |
| Receive an immediate factual alert or daily digest | [Routing](#routing) |
| Send critical alerts now and medium alerts weekly | [Automation](#automation) |
| Send High and Critical summaries automatically | [Automatic AI email](#automatic-ai-email) |
| Send the same approved Persian text by email, Telegram, Bale or Element | [Stable alerts](#stable-alerts) |
| Approve a Persian AI summary | [Review](#review) |
| Check whether a message was accepted | [History](#history) |
| Stop a send, change credentials or unsubscribe | [Pause, edit and revoke](#pause-edit-and-revoke) |
| Diagnose an empty queue, delivery failure or missing font | [Troubleshooting](#troubleshooting) |

**Start small.** Choose one active project, one test mailbox or private chat and one rule. Confirm that a single message arrives before adding other channels. For a completely local trial, use **Automation → Preview last 7 days** without a recipient.

## How the parts fit

| Part | Purpose | Example |
| --- | --- | --- |
| Connection | Identifies an outbound provider and the identity allowed to send. | A restricted SMTP relay or one Telegram bot. |
| Recipient | Stores a verified mailbox or chat and the projects allowed to reach it. | `SOC pilot`, authorized for the `Web` project. |
| Selection policy | Determines which project events qualify. | New publications and CVSS threshold changes for subscribed PHP products. |
| Rule | Chooses what to send, when and to whom. | Immediate factual alerts for Critical or KEV records. |
| Review | Records a human decision for one version and destination. | Approve a Persian summary for `SOC pilot`. |
| Delivery history | Tracks checks, verification, attempts, delays and provider acknowledgments. | A queued digest becomes Accepted after the provider acknowledges it. |

**Keep the two notification systems distinct.** This guide covers the organization-level Notifications Center. Existing project notifications, Airflow automation actions and system incident alerts have their own settings. Inspect existing project rules for the same audience to avoid duplicate messages. Enabling a new channel here does not configure those other systems. See [legacy email notifications](../README.md#legacy-email-notifications).

### Access and prerequisites

| Action | Required access or configuration |
| --- | --- |
| Open Notifications and view project history | An active organization owner/admin or a member who can view notifications for an accessible active project. Visibility follows projects. |
| Manage a Telegram, Bale or Element connection and recipients | Active organization owner or admin. |
| Manage an SMTP connection and its recipients | Active organization owner or admin **and** staff superuser. |
| Create a factual route | An active project with permission to view and manage notifications and manage automations. |
| Set an AI reviewer or manage intelligent automation | Organization administrator with the required project permissions. |
| Approve an AI message | Assigned primary or backup reviewer with the project management permissions above. |
| Regenerate from Review | Eligible assigned reviewer who is also a staff superuser and organization administrator. |
| Resolve an uncertain project delivery | Organization admin with management permission for that project. |

Use an active project with at least one current subscription. Before turning on delivery, open [Smart CVE selection](selection-ai.md#smart-cve-selection), preview the project and save **Selected matches** or **All matches**. A preview-only rule stays outside automatic delivery.

An operator should verify that `webserver` and `notification-worker` are running with the same original `NOTIFY_SECRET_KEY`. New deployments generate this key. Existing installations should follow the [upgrade procedure](../NOTIFICATIONS.md#install-or-upgrade). Protect the original environment file and database. Recipient addresses and nonsecret connection settings are stored in the database. A new random key cannot decrypt existing credentials.

```sh
docker compose ps webserver notification-worker
```

Include `ai-worker` when testing AI drafts. Run one notification worker per installation. An internet connection on an administrator's laptop cannot substitute for a network route from the worker.

## Channels

![Notification connections and destinations](images/channels.png)

Open **Channels** at `?tab=channels`. An administrator sees a worker indicator, a count of queued jobs, jobs needing attention, available providers and existing connections. Regular project users see an explanation of who manages connections.

1. Choose **+ Add connection** next to **Email · SMTP**, **Telegram**, **Bale · بله** or **Element · Matrix**. For IP-authorized mail choose **+ Anonymous relay**.
2. Enter a recognizable connection name, up to 64 characters. Use one identity per connection. Never put a token in the connection name.
3. **Save connection** stores the settings locally. **Check connection** makes an external request without posting or sending a message. **Refresh status** to see the result.
4. Confirm the sender or bot identity. Then **Manage recipients** and verify a single approved destination.

**Channel symbols.** Each channel has a small symbol next to its full name on connections, recipients, rules, previews, History, System health and reports. The symbols are neutral outlines drawn for Nightwatch and stored in `web/cves/templatetags/nightwatch_ui.py`. They are not provider logos, they load nothing from another site and screen readers skip them because the name follows. An unknown channel gets a plain message symbol. To use a provider's own logo, check its usage terms first and record the source and permission here.

| Channel | Symbol | Source |
| --- | --- | --- |
| Email · SMTP | Envelope | Drawn for Nightwatch |
| Telegram | Paper plane | Drawn for Nightwatch |
| Bale · بله | Speech bubble with a check mark | Drawn for Nightwatch |
| Element · Matrix | Letter between brackets | Drawn for Nightwatch |

### Anonymous SMTP relay

![Company relay form with anonymous delivery selected](images/relay.png)

Use this option if the company mail team permits sending from the application server's outgoing IP. The relay may enforce a sender domain, recipients, TLS and rate limits even when no directory account is required.

**Message to the mail administrator**

> We are preparing an application to send security alerts to an internal test mailbox. Please confirm the relay DNS name on its certificate, destination IP, port, STARTTLS or implicit TLS, approved From address, permitted recipients and rate limits. Please allow the outgoing address seen from our notification worker, including NAT. If the certificate uses an internal CA, please provide its public PEM chain.

The destination and source IPs serve different purposes. For example, the worker may reach a relay at `10.20.4.25`, while the relay sees connections from `10.20.8.12`. Enter the first IP in **Relay IP**. The second belongs in the mail team's source allowlist. Both addresses below are fictional examples.

| Field | Example | What to check |
| --- | --- | --- |
| Connection name | `Company relay` | Choose a clear internal label. |
| SMTP hostname or IP | `relay.example.org` | Use the DNS name on the TLS certificate. An IP-only host needs a matching IP certificate. Omit schemes, paths and ports. |
| Relay IP (required for private networks) | `10.20.4.25` | The worker connects directly to this address and verifies the certificate using the hostname. |
| Port | `25` | The anonymous shortcut suggests 25. Confirm the actual port. Supported choices are 25, 465, 587 and 2525. |
| Encryption | **STARTTLS required** | Choose the confirmed mode. For implicit TLS, select **Implicit TLS**. The application requires TLS 1.2 or newer. |
| Authentication | **Anonymous relay · no username or password** | The form clears and disables credential fields. SMTP login is skipped. |
| From address | `alerts@example.org` | Use the authorized sender address. This is also the SMTP envelope sender. |
| Sender name | `Security Monitoring` | Optional, up to 80 characters. A Persian display name is supported. |
| Reply-To | `soc@example.org` | Optional, use a monitored address. |
| Internal certificate authority | Public CA chain, if needed | Expand the field and paste public PEM certificate blocks, up to 16,384 characters. Never upload a private key. |

An anonymous connection still needs encrypted transport. If the relay supports only plaintext SMTP, ask the mail team for a TLS-enabled connector. For a private relay, the worker needs a permitted network path from Docker to the company network.

Save and check the connection, then [verify a recipient](#verify-a-recipient). A connection test performs a handshake and a relay availability check. Only an actual verification email demonstrates that the approved sender can reach the chosen mailbox.

### Authenticated SMTP

Use **Email · SMTP → + Add connection**. Follow the same host, destination IP, sender and CA instructions. Choose **Username and password** and enter the assigned SMTP username and app password through the form. Common examples are port 587 with STARTTLS and port 465 with implicit TLS. Use the pair confirmed by your provider.

- Enter ASCII credentials and email addresses. The username and password fields accept up to 254 and 1,024 characters respectively.
- SMTP AUTH must be permitted for this account. For an OAuth-only mailbox, obtain a compatible relay from the mail administrator.
- **Check connection** performs TLS verification, login and an availability check. It sends no email.
- Keep provider secrets out of screenshots, exported logs, tickets and Git. The connection form stores the encrypted credential. An existing password can be left blank when the stored configuration remains unchanged.

### Telegram and Bale

![Telegram bot and connection form](images/telegram.png)

Both channels use a **Bot Token**. Each provider needs a separate bot, connection, check, recipient and rule. Do not copy a Telegram token to Bale or a Bale token to Telegram.

| Channel | Provider endpoint used by the worker | Connection check | Verification or alert |
| --- | --- | --- | --- |
| Telegram | `api.telegram.org`, HTTPS 443 | `getMe` | `sendMessage` |
| Bale · بله | `tapi.bale.ai`, HTTPS 443 | `getMe` | `sendMessage` |

1. Create a bot through the chosen provider's bot administration service. Secure its token in your organization's approved secret store.
2. Start a private chat with the bot or give it permission to post in the intended test group or channel. Obtain the numeric chat ID or supported public channel username from the authorized chat administrator.
3. In **Channels**, select the correct provider's **+ Add connection**. Use an alias such as `Telegram pilot` or `Bale pilot`. Enter only the Bot Token, without a URL, quotation marks, spaces or a Bearer prefix.
4. **Save connection → Check connection → Refresh status**. Confirm that the returned username and numeric identity belong to the intended bot. An identity check cannot prove the bot can post to a particular chat.
5. [Verify the recipient](#verify-a-recipient). Numeric IDs preserve any leading minus sign. A public username must begin with `@`, then a letter, followed by letters, digits or underscores. The worker verifies the returned chat identity and records a stable numeric ID after a successful verification message.

No incoming webhook is needed. The bot API includes the token in the request path. Keep full provider request URLs out of logs and monitoring traces.

### Element · Matrix

Nightwatch can send encrypted alerts to one private room on your company's Matrix homeserver. Element is the app people read them in. The channel is off until the operator adds a key, an approved homeserver and the sender service. The other channels do not need any of this.

Nightwatch has its own sender session with its own encryption keys. It only sends encrypted messages. If a room is not encrypted, or its members or rules changed since you approved it, the message waits and the page shows why.

**Message to the Matrix administrator**

> Please provide a dedicated Matrix sender account for Nightwatch, without administrator rights, and the approved homeserver address with its IP, port and any base path. If the certificate uses an internal authority, please include its public PEM chain. Please create an invite-only encrypted test room, invite the sender and confirm the internal room ID, the allowed members, federation and the history policy. Please create one new session for this account that no other app uses, and deliver its access token, and the refresh token if sessions expire, through our approved secret manager. We also need a contact who can sign in to Element as this account once to confirm the session, and one tester on desktop and mobile. Do not send a password, token or recovery key by email.

**Prepare the service.** The operator does this once. A Matrix access token is not a bot token, and the address of the Element web app is not the homeserver.

1. Run `python3 deploy.py matrix-key`. It adds a separate encryption key to `.env` and leaves an existing one alone. Back up `.env`.
2. Set the approved homeserver and turn the service on in `.env`. The value is the certificate name, port and optional base path, then the IP address. Separate several entries with a space. List every address that DNS returns.

   ```dotenv
   MATRIX_DESTINATIONS="matrix.example.org:443=10.20.30.40"
   COMPOSE_PROFILES=matrix
   ```
3. For an internal certificate authority, place its public PEM bundle at `docker/matrix-trust/ca.crt`.
4. Run `python3 deploy.py validate`, `build`, `up` and `check`. Then confirm that the service is healthy.

   ```sh
   docker compose ps matrix-worker
   ```

**Connect the sender.** An organization owner or admin does this in **Channels**.

1. Choose **+ Add connection** next to **Element · Matrix**. Select the homeserver, enter the full account ID, such as `@nightwatch:example.org`, and paste the access token. Add the refresh token if you received one. Both are write-only.
2. Choose **Save connection → Check connection → Refresh status**. The first check creates the sender's encryption keys and then asks for a confirmation.
3. Sign in to Element Web or Desktop as the sender account, in a session that is already verified. Compare the session ID with the one from the Matrix administrator. Then paste the `/verify` command shown on the page into any room. Element runs it locally and posts nothing.
4. Choose **Check connection** again. The page shows **Confirmed in Element**.

Never use a token from a person's own Element session. Nightwatch refuses a session that already has encryption keys from another app.

**Approve a room.** Use a small, dedicated room with at most 50 people.

1. In Element, open **Room settings → Advanced** and copy the **Internal room ID**. It starts with `!`. Room names and `#` addresses are refused because they can point to another room later. Upper and lower case matter.
2. Choose **Manage rooms**, enter an alias and the room ID, and select the projects. **Send daily and weekly digests as quiet notices** usually keeps digests from alerting. Single alerts are not affected.
3. Choose **Check room**. This sends nothing, joins nothing and marks nothing as read. If an invitation is waiting, tick the box and choose **Accept this invitation**. Only this exact room is joined.
4. Compare **People who can read alerts** with the approved team. Invited people are on the list too. Tick the box and choose **Approve this audience**.
5. Choose **Send verification code**, read the code in Element and enter it within ten minutes. Then choose **Enable room** and set up [Routing](#routing) or [Automation](#automation). Approval never creates a rule.
6. Under **Client results**, record which clients showed the message and whether an alert appeared. Nightwatch cannot see this. Test every client your team uses.

| What a room needs | Why |
| --- | --- |
| Encryption is on | Nightwatch has no unencrypted mode. |
| Only invited people can enter | Otherwise the list of readers cannot be approved. Element allows guest accounts by default, but they also need an invitation and appear on the list. |
| Every member and invited person has a verified Element session | Alerts are encrypted for verified sessions only. Unverified sessions cannot read them. |
| No bridge and no replacement room | A bridge can copy messages out. Nightwatch never follows a replacement by itself. |
| The sender may post encrypted messages | The sender needs no other right. |

**When something changes.** Nightwatch reads the room's members, their identities and its rules again before every message. A new person, a changed identity, a different history or join rule or a new bridge holds the message and asks for a new approval. A new approval cancels waiting messages, turns off the room's rules and needs a new code, so that nothing written for the earlier audience reaches the new one. A member who leaves also needs a new approval. Accepting an invitation that you already approved changes nothing. Every approval is due for review after 90 days.

**What the history shows.** **Accepted by homeserver** means that the homeserver stored the encrypted message. The line below it counts the verified sessions that received the key. It does not show that anyone read the message. If the connection breaks after sending, the message is **Uncertain** and is not repeated.

**Who can read what.** The homeserver sees the sender, the room, the time and the size, but not the text. Members keep what they received, also after they leave. Nightwatch never reads the room's conversation. It cannot delete or edit a sent message.

**Replace or revoke a session.** To replace it, ask for a new session and choose **Edit or replace secret**. Every room then needs a new approval and code. To revoke it, choose **Revoke stored credential**, and also sign the session out on the homeserver. Do the same after [restoring a backup](operations.md#restore-the-matrix-sender).

### Verify a recipient

![Bale connection form before recipient verification](images/bale.png)

A verified destination does not automatically receive project alerts. You still need to enable it and authorize a rule.

1. Select **Manage recipients** on the checked connection. In **Add recipient**, enter a short **Recipient alias** such as `SOC pilot`.
2. Enter one mailbox, for example `soc-pilot@example.org`, or one authorized chat ID. Use a separate recipient for each destination. A mailing list counts as one mailbox and may reach many people.
3. Check only the **Projects allowed to use this recipient**. Select **Save recipient**. The state should be **Unverified**.
4. Confirm the displayed address or chat with its owner. Check **I authorize a test message to …** and choose **Send verification code**. This sends a real Persian verification message containing a six-digit code and no CVE data.
5. Refresh after receiving the message. Enter all six digits, including any leading zero, within ten minutes and choose **Verify recipient**. Five wrong attempts invalidate the code. A new request replaces the previous challenge.
6. Confirm **Verified · Paused**. Check that the connection is **Available**, then choose **Enable recipient**. When the state is **Enabled**, continue to **Set up routing** or **Automation**.

A pending or recently run connection check or verification request may require a one-minute wait. If the verification button is absent, confirm that the connection is available, the recipient is unverified and the address is not suppressed.

### Connection status and System health

After the first connection check, the worker schedules periodic checks approximately every 15 minutes. A delivery attempt can also update the channel's health. Under **Settings → System health**, authorized site administrators can inspect notification availability, last check, latest successful contact, latency, enabled recipients and worker heartbeat.

| Status | Meaning and action |
| --- | --- |
| Not configured | No connection exists for the provider. No check goes out. |
| Untested | Saved, awaiting the first check. Select **Check connection**. |
| Available | Most recent contact succeeded within the freshness window. Verify an actual test destination separately. |
| Unavailable | A recent operation failed. Read the channel detail and History before editing. |
| Stale | More than 35 minutes since the latest contact. Confirm worker health and run a fresh check. |
| Paused | An operator paused the channel or a blocked condition disabled it. Resolve the cause and review held work. |
| Worker awaiting heartbeat | No recent worker heartbeat within three minutes. Check the service and database before requesting another test. |

## Routing

![Routing a project event to a recipient](images/routing.png)

Use **Routing** at `?tab=routing` when one priority and one delivery mode are enough. For different actions per severity, use [Automation](#automation). The two kinds of rules can coexist. Start with one to avoid unexpected overlap.

| Mode | Behavior |
| --- | --- |
| Immediate factual alerts | Send catalog facts for new eligible events after scanning, subject to quiet hours. No AI call is required. |
| Daily factual digest | Group qualifying events at the next local digest time outside quiet hours. |
| Approved AI summaries | Show matching private drafts to the assigned project reviewer. Only the reviewed version for this recipient can be queued. Choose a reviewer with the required permissions. |

### Create a rule

1. Open **New rule**. Select one active **Project** and one verified, enabled **Recipient** authorized for that project.
2. Select **Delivery mode**. For an AI route, an organization administrator must assign the reviewer. An AI route alone does not generate a draft. Use [AI Manager](selection-ai.md#ai-manager) for a manual preview or eligible project enrollment.
3. Select **Priority**. **All eligible CVEs** uses the upstream selection as it stands. **Critical** means CVSS 9.0 or above. **CISA KEV** requires a KEV listing. **Critical or KEV** accepts either. A record rejected by Smart CVE selection cannot qualify through a priority setting.
4. Set an IANA **Time zone**, such as `Asia/Tehran` or `UTC`. The default **Daily digest time** is 08:30. Leave both quiet-hour fields blank for unrestricted delivery, or supply two distinct times. A window of 22:00 to 07:00 spans midnight.
5. Confirm **Authorize this delivery rule for the selected recipient**, then choose **Save and enable**. Confirm the card shows **Active** and the intended project, recipient, time zone and mode.

**Example.** A new Critical factual alert qualifies at 23:15 under quiet hours of 22:00–07:00. The immediate route holds it until 07:00 local time. If a separate daily route includes the same event, that rule may also send it at 08:30. Use one intelligent automation rule to distribute events across schedules when you want mutually exclusive actions.

Changes to the selection policy require saving the route against the new policy. Use **Edit rule** for settings on the same project, recipient and mode. Saving cancels pending messages. Create a separate rule to change any of those three identifiers.

## Automation

![Automation conditions and decision settings](images/automation.png)

Open **Automation** at `?tab=automation`. This is the organization's intelligent automation builder. It applies the project's Smart CVE selection first, then decides which destination action to take for each event.

### Automatic AI email

![Automatic email rule with High and Critical assigned to AI and the other severity levels on the dashboard](images/smtp-preset.png)

Use this opt-in rule for a project that should email a Persian AI summary for each new High or Critical CVE. You authorize one recipient up front. Existing rules keep their review requirements. No individual review is needed when all checks pass.

1. **Project.** Subscribe to the vendors or products you monitor. Enable [Smart CVE selection](selection-ai.md#smart-cve-selection). Include publication events and, if needed, score changes. A CVE excluded by selection cannot reach this rule.
2. **Email.** In [Channels](#channels), configure SMTP. For an [anonymous relay](#anonymous-smtp-relay), leave both username and password empty. Check the connection, [verify the recipient](#verify-a-recipient), authorize that project and enable the address.
3. **AI.** Verify the destination, pass the detailed Persian sample and enable private previews. In [AI Manager → Projects](selection-ai.md#projects), select **Only generate drafts requested by active Notifications → Automation rules**, authorize the project and click **Start automatic drafts**. Pause and re-enroll an existing unrestricted project if you want to limit what it sends to AI.
4. **Automation.** Choose **Use High + Critical AI email preset**, then select the project and SMTP recipient. Both severity rows use **AI · automatic email**. All other rows are **Dashboard only**. Patch alerts, updated daily analysis and fallback are off. Leave quiet hours blank for delivery as soon as the workers finish.
5. **Authorize.** Choose **Preview last 7 days**. Check the project, address and estimated volume. Confirm both the automatic email permission and the recipient, then choose **Confirm and enable** within 15 minutes. This starts with new matches only.
6. **Observe.** Follow the CVE in **Recent decisions**, AI Manager activity and **History**. The notification and AI workers scan independently every few minutes. Limits on daily AI requests and quiet hours can delay delivery. The SMTP relay's acceptance does not guarantee inbox delivery.

For example, an eligible CVE scored 8.3 requests a Persian summary. A score of 9.7 follows the same path with a Critical header. A score of 6.4 stays on the dashboard. For a selected High or Critical severity, automatic email takes precedence over KEV, patch and update actions. A separate withdrawal correction can still apply to past recipients. Other routing rules and legacy notifications run independently.

**When delivery stops.** Unattended mail requires a validated automatic draft with current evidence. A review flag, conflicting evidence, malformed output, a rejected draft for that evidence or a failed AI call prevents automatic delivery. There is no facts-only fallback for this action. Check **Recent decisions** for **Withheld** and inspect AI Manager. For human review use a separate **Approved AI summaries** route. Changes to project consent, subscriptions, the AI configuration or a destination can pause the rule. Verify the affected settings, re-enroll the project when needed and confirm a fresh preview.

### Stable alerts

A stable alert has fixed Persian wording. The model only confirms facts from a closed list, each tied to a source. Nightwatch checks that the answer matches the evidence exactly, then writes every sentence, number, version and link itself. A different model gives the same message or no message. The alert can go to a verified mailbox, Telegram chat, Bale chat or Element room, and it is off until you turn it on for each one.

**Before you start.** Two people approve the exact wording, the current model passes the comparison and an administrator activates the profile. See [Output profiles](selection-ai.md#output-profiles). The project also needs an active [enrollment](selection-ai.md#projects).

1. In **Automation**, choose **Use High + Critical stable alert preset**, then select the project and one verified recipient. Both severity rows use **Stable AI · automatic**. Other severities and the new KEV row cannot use it.
2. Set the limits for this recipient. **Stable alerts per day** is 20 by default, and extra alerts wait for the next day. **Stop trying after** is 72 hours. An alert that is still unsent by then is withheld. **Send one more alert if a High CVE becomes Critical** is off by default and needs score events without a CVSS threshold in Smart CVE selection.
3. Choose **Preview last 7 days** or **Preview last 30 days**. The preview shows the exact text for this recipient's channel and how many alerts would be sent, withheld or skipped as already sent. It assumes that the model returns the facts in the evidence. It makes no AI or provider request.
4. Confirm the stable alert permission and the recipient, then choose **Confirm and enable**. To add another mailbox or chat, choose **Use for another recipient** on the saved rule. Each recipient needs its own preview and confirmation.

| Situation | Result |
| --- | --- |
| Several recipients for one project | One model check. Each recipient gets its own message, limits, quiet hours and receipt. |
| Two projects match the same CVE for the same address | One alert. If the first rule loses permission before sending, the other rule can take over. |
| The wording, model or CVE text changes after an alert | No second alert. Records that prevent a repeat stay for 90 days. |
| A rule already sends automatic AI email for the same project and address | The new rule is refused. Edit the existing rule to move to stable alerts. |
| One provider limits or rejects a message | Only that message waits or fails. Another channel never replaces it. |
| The receipt is unknown | It stays **Uncertain** and is not repeated. [Reconcile](#retry-and-reconcile) it with the recipient. |
| A reviewer rejected an earlier summary for the CVE | The alert is withheld for that project. |
| The facts change before sending | Nothing is sent. The same event is checked again with the new facts. |
| A publisher withdraws a fix that an alert named | With [follow-ups](#follow-up-when-a-fix-is-confirmed-later) on, the recipient gets a correction in the approved wording. |

**When an alert is withheld.** **Recent decisions** shows the reason. Common reasons are an impact or condition that has no approved wording, sources that disagree, an unclear version range, a missing score, a text longer than the chat limit and a product name that Bale would change. There is no facts-only fallback. Three wrong answers in a row pause stable alerts until a new model check passes. Existing rules and reviewed drafts keep working.

### Official fixes in AI emails

When an enabled [vendor feed](level8/official-patches.md#start-the-feeds) covers the CVE, its AI email includes the section «وصله‌ها و پیوندهای رسمی». Each entry gives one product and release, the publisher's status, the fixed version or KB, the restart requirement and links to the publisher. Nightwatch builds this section from stored advisories. The AI service does not write it or supply its links. If no enabled feed covers the CVE, the email keeps its previous layout.

- **KB links stay with their release.** Microsoft Support and Update Catalog links appear only on the Windows row that lists that KB. A row without a confirmed KB links to the Microsoft Security Response Center.
- **A workaround is not shown as a patch.** Mitigations, open issues and releases without a fix each have their own wording.
- **Old feed data is flagged.** Rows from a feed that has missed its refresh window are left out, and the email asks the reader to check the publisher again.
- **The section lists up to eight entries.** The link to the Nightwatch record shows the rest.

To see it before enabling a rule, run **Preview last 7 days** in **Automation** and check **Official fixes shown in the email**. This appears when a matching CVE has advisory data. Previews in **Review** and AI Manager show the same section.

If a publisher changes or withdraws a fix before delivery, the result depends on the route. An automatic email still goes out and shows the current data. A reviewed email is held and its item returns to **Review**, because the approval covered the earlier fixes. Telegram, Bale and Element messages do not include this section unless the rule sends [follow-ups](#follow-up-when-a-fix-is-confirmed-later).

### Follow-up when a fix is confirmed later

A publisher often confirms a fix days after the first alert, without any change to the CVE record. An intelligent automation rule can send one follow-up to the same recipient when that happens. This is off by default. Rules saved before this option existed keep their behavior.

1. Enable the [vendor feeds](level8/official-patches.md#start-the-feeds) you need, and include **New patch or remediation reference** in Smart CVE selection.
2. Open the rule with **Edit and preview**. Under **Official fixes after an alert**, choose **Send the first fix** or **Send fixes and changes**. A later change means a different fixed version, KB or restart requirement for the same release. New wording alone never counts.
3. Optionally limit the severity, the products or releases, and the number of follow-up messages per day. The defaults are High and Critical, every release and 10 messages.
4. Choose **Preview last 7 days** or **Preview last 30 days**. The preview lists examples under **Would send** and **Withheld**, each with its reason. It uses alerts this recipient already received and the publishers' current data, and sends nothing.
5. Confirm the separate permission for follow-ups, then the recipient, and choose **Confirm and enable**. Only fixes confirmed after activation are sent.

**Who receives it.** The same recipient must have an accepted alert for the CVE, in the same project, in the last 30 days. Exactly 30 days qualifies. Nightwatch checks this when it finds the fix and again right before sending. The subscription, permissions, selection policy and recipient must still be valid. A follow-up does not start a new 30-day period. An alert in another project does not count.

**What it contains.** Each message names the product, release, fixed version or KB, and the publisher's page. The text is written by Nightwatch without an AI call. Fixes for several releases of one CVE share a message, and email groups several CVEs. Alerts from a rule with follow-ups also name any fix that is already known, in Telegram, Bale and Element too, so a second message is not needed.

**What stays on the dashboard.** **Automation → Official fix decisions** shows each decision and its reason.

| Reason | Meaning |
| --- | --- |
| More than 30 days since the previous alert | The fix arrived too late for a message. Plan it from the finding. |
| Receipt of the earlier alert is unknown | The alert may not have arrived. Record its outcome in **History**. If you choose **Received**, the 30 days still count from the day it was sent. If you choose **Confirmed missing**, no follow-up is sent. |
| First import of this publisher document | Nightwatch had not followed this publisher before the alert, or the publisher dates the fix before it. Importing history never sends messages. |
| Later change · this rule sends the first fix only | Choose **Send fixes and changes** to receive later changes. |
| Already queued for this address by another rule, or canceled by a manager | The address gets one message about a fix, even if two projects use it. |

**Limits.** Quiet hours always apply. When the daily limit is reached, the remaining items wait for the next day and **History** shows the reason. A follow-up with an unknown receipt is never sent again automatically.

**Corrections.** If the publisher's current data no longer confirms a fix that a message named, the recipients of that message get a correction within 30 days of it. Corrections are not counted in the daily limit. If a feed is late, failing or no longer lists the release, no correction is sent, because that does not show that the fix was withdrawn.

### Run a local simulation

1. In **Rule builder**, choose a project you manage. Leave **Recipient** blank to estimate volume without a connection. With no recipient the simulator cannot use that recipient's prior delivery history.
2. Under **Event and severity**, select an action for each row. Under **Updates and review**, choose patch handling, updates, reviewers and fallback. Set the **Delivery window**.
3. Choose **Preview last 7 days** or **Preview last 30 days**. This reads the local catalog without AI calls or provider messages.
4. Inspect the action totals, next daily and weekly windows, and up to 30 example CVEs. The simulator counts the latest qualifying project event per CVE before deduplication and batching. It uses today's subscriptions and available delivery history. It cannot predict an exact message count.
5. If the result is too broad, narrow the selection or change a severity action and preview again. A disabled project policy, missing recipient, stale connection or absent required reviewer can prevent activation even when a simulation succeeds.

### Default decisions

| Event or CVSS band | Starting action | What happens |
| --- | --- | --- |
| New CISA KEV entry | Immediate facts | A new KEV listing takes precedence over the normal severity action. |
| Critical, 9.0–10.0 | Immediate facts | Sends a factual alert without waiting for the AI service. |
| High, 7.0–8.9 | AI · daily report | A reviewed summary joins the next daily window. |
| Medium, 4.0–6.9 | Weekly facts | Factual summary at the next weekly window. |
| Low, above 0 and below 4.0 | Dashboard only | Record the decision locally. |
| Unscored or zero | Dashboard only | Leave the item in the project for inspection. |

Every row supports **Dashboard only**, **Immediate facts**, **Daily facts**, **Weekly facts**, **AI · after approval**, **AI · daily report** and **AI · weekly report**. These AI actions require approval. High and Critical also offer [AI · automatic email](#automatic-ai-email) with separate authorization. Approving after a report cutoff puts the item into the next applicable window.

**A factual-only pilot.** Keep KEV and Critical immediate, change High to **Daily facts**, keep Medium weekly and leave Low and unknown on the dashboard. Clear **Request updated daily analysis for previously notified material changes** as well. If it remains enabled, the form still requires an AI reviewer even when all severity rows are factual.

### Updates and review

| Option | Default | Effect |
| --- | --- | --- |
| Send new patch references immediately to prior recipients | On | Uses an accepted delivery for the same project, destination and still-matching subscription within the retained history. A patch reference is a prompt to verify a fix. It reacts to the CVE record. For fixes confirmed by a publisher, use [follow-ups](#follow-up-when-a-fix-is-confirmed-later). |
| Request updated daily analysis for previously notified material changes | On | Requests an updated reviewed analysis for an eligible change such as affected scope or a score crossing. A crossing into Critical follows the Critical action. |
| Assigned reviewer for AI summaries | Empty | Required for reviewed AI actions or updated daily analysis. The reviewer must be able to manage the project. |
| Backup reviewer | Empty | Optional, distinct authorized user. Either assigned reviewer can decide. One approval is sufficient. |
| Allow facts only after a confirmed AI failure and a 30-minute wait | Off | A confirmed generation failure or qualifying recovery outage may permit facts only. Eligibility is checked again at send time. An absent configuration, budget exhaustion, a pending review or a held or rejected draft alone cannot authorize fallback. |
| Allow immediate Critical and new KEV alerts during quiet hours | Off | Applies to qualifying immediate actions. Daily and weekly cutoffs still apply. |

The default time zone is `Asia/Tehran`, report time 08:30 and weekday Monday. Choose a weekday and time that match the reviewer shift. Select both quiet-hour boundaries or leave both blank.

**Corrections.** Include **Withdrawn or rejected** in Smart CVE selection if a previous recipient should receive a withdrawal correction. The worker performs a separate check for prior accepted deliveries on the current rule. A withdrawn CVE can lose its product tags. The worker still requires an authorized destination and a matching previously delivered subscription. An unrelated recipient newly added to the project has no prior acceptance.

### Confirm and monitor

1. Choose the verified, enabled recipient. For reviewed AI actions, assign the reviewer and optional backup.
2. In [AI Manager → Projects](selection-ai.md#projects), enroll the project separately before live events arrive. Select **Only generate drafts requested by active Notifications → Automation rules** to exclude factual and dashboard-only items from new automatic drafting. The unrestricted project mode can generate drafts for all qualifying events.
3. Preview again, inspect the next report times in local time and UTC, and resolve any activation blockers. If automatic drafting is off, the page warns that AI items will wait. Automatic email requires an active AI enrollment before activation.
4. Choose **Authorize this recipient for new events only**, then **Confirm and enable** within 15 minutes. If a setting, destination or permission changed, repeat the preview.
5. Under **Saved rules**, check the state, time zone, last scan and reviewer. The worker generally checks active rules every few minutes after catalog import. Newly activated rules do not send historical messages.
6. Inspect **Recent decisions** for the latest 40 entries. Each entry links the CVE, project and recipient to the chosen action and reason. A waiting AI item needs a matching draft. Reviewed actions also need a human decision. A superseded item has a newer event. A duplicate may already be covered by an equivalent delivery.

A project and recipient pair has one intelligent automation rule. **Edit and preview** followed by confirmation replaces that rule, supersedes waiting decisions and cancels pending messages. Equivalent factual matches for the same destination can share a delivery. Different purposes, schedules and independently configured legacy actions can still produce multiple messages.

## Review

![Notification review queue](images/review.png)

Open **Review** at `?tab=review`. **Recent drafts** lists up to 25 recent successful private previews per active assigned rule. Intelligent automation shows drafts tied to a waiting decision. A successful synthetic sample stays in AI Manager.

1. Choose the CVE beside the intended recipient alias. Verify the project, destination and revision.
2. Expand **Public source record** and compare it with **Internal Persian analysis and official sources**. Check affected versions, deployment prerequisites, impact and remediation. A warning marks uncertainty or limited evidence.
3. Inspect the selected provider's exact preview. Expand **Plain text** for the email alternative. The delivery worker later adds the recipient's unsubscribe link. The longer internal analysis stays private.
4. Choose a decision. A changed record, policy, route or newer revision can invalidate the preview. Reopen it before acting.

| Control | Effect |
| --- | --- |
| **Approve and queue** | Queues this revision for this recipient. The worker rechecks permissions, evidence, approval, timing and destination before submission. |
| **Reject** | Requires a decision note of up to 240 characters. Edit or regenerate before a later approval. |
| **Edit Persian draft → Save for review** | Modify Persian fields, actions and uncertainties. Put one action or uncertainty per line. Record the reason, then reopen and approve the new revision. Editing retains the source citations, so keep the action list aligned with cited fields. |
| **Request another draft → Generate new preview** | Available to authorized assigned site administrators. Sends the public record to the configured model again and can use quota. |

If evidence sources disagree about versions, save a reviewed edit with the resolution and reason before approving. If a previous delivery is already running, accepted or awaiting reconciliation, investigate that delivery before deciding again.

### What the recipient sees

![Synthetic critical alert rendered in Persian with Vazir in a browser](images/email.png)

| Severity | Email header and channel marker |
| --- | --- |
| Critical | Red |
| High | Yellow |
| Medium | Blue |
| Low | Green |
| Zero, unknown or withdrawn | Neutral styling with a distinct label or correction notice |

- **Email** uses the supplied Vazir 16.1.0 regular and bold files, right-to-left Persian text, left-to-right technical identifiers, CVSS, EPSS, KEV, timestamps, references and a plain-text alternative. Approved AI drafts include a concise explanation, conditions, impact and actions, plus [official fixes](#official-fixes-in-ai-emails) when a vendor feed covers the CVE.
- **Telegram, Bale and Element** use compact text, a severity marker, an identifier, a short summary and an official reference. Chat clients control typography. A single summary uses up to 450 characters. In a grouped digest the excerpt per record is shorter.
- **Digests** group up to 20 items in one email or three in a bot message. Larger sets split into multiple messages. One item can use a single-CVE subject even if it came from a scheduled route.

## History

![Delivery history and available filters](images/history.png)

Open **History** at `?tab=history`. **Delivery history** shows the latest 100 matching jobs. Filter by **Project**, **State**, exact **CVE**, partial **Recipient alias** and **Created · UTC**. The date refers to job creation rather than local inbox time. Choose **Clear filters** to start over.

Expand **Activity** to inspect attempts, notes, due time, approval author and revision where available. A stable alert also shows the exact message that was prepared for that recipient. Connection checks and verification jobs appear for administrators. Check **Review** for editorial decisions that did not queue a delivery.

| Job state | Interpretation | Next action |
| --- | --- | --- |
| Passed | Connection check succeeded. | Verify a recipient separately. |
| Queued | Waiting for the worker, next report, quiet-hour boundary or a retry. | Read the due time and activity. An authorized manager can cancel. |
| Sending | The worker has claimed the job. | Wait before changing that destination. |
| Accepted | The provider acknowledged submission. | Confirm inbox, chat or quarantine status with the recipient if needed. |
| Held | A pause, a local validation issue or a changed Element room is preventing delivery. | Review the cause before resuming or discarding. |
| Failed | A failure was recorded. | Correct the cause. For an eligible project delivery, select **Retry this destination**. For a failed scan, review and resume the rule. |
| Uncertain | Submission may already have reached the provider. | Confirm receipt externally. Do not resend blindly. |
| Canceled | A user canceled the job or its evidence, eligibility or settings changed. | Check the reason, current policy and later decisions before authorizing new work. |

### Retry and reconcile

- Known transient delivery failures can retry after approximately 1, 5 and 20 minutes, with a small random delay and provider rate limits. Connection checks and verification requests have their own controls.
- A worker interrupted during sending can leave an uncertain job. **Activity** shows the time of that attempt. For a routed delivery, an authorized administrator selects **Received** or **Confirmed missing** and chooses **Record outcome**. Received becomes Accepted. Confirmed missing becomes Failed and can be considered for a manual retry.
- Verify every destination separately. A bot receipt does not prove email delivery, and provider acknowledgment does not prove a person read the alert.
- Completed delivery details normally remain for 30 days. Accepted alerts for a project and recipient with [follow-ups](#follow-up-when-a-fix-is-confirmed-later) remain for 90 days, so that later decisions can be explained. They join the archived daily counts after that. Uncertain outcomes are excluded from routine archival. The notification worker archives aggregated daily project and provider counts for up to 365 days. Inspect **Settings → Audit logs** for administrator decisions under the [audit policy](../RECOVERY.md#audit-logs).

## Pause, edit and revoke

| Intent | Action | Consequence |
| --- | --- | --- |
| Stop one policy | **Routing** or **Automation → Pause rule** | Pending deliveries are held. Choose how to handle them on resume. |
| Temporarily stop one mailbox or chat | **Channels → Manage recipients → Pause recipient** | Existing verification is retained. Enable the recipient again after reviewing the hold. |
| Pause a provider | **Channels → Pause** | Pending sends are held. Queued check and verification requests can be canceled. |
| Change an address or allowed projects | **Edit recipient → Save recipient** | Cancels affected pending work, disables its routes and requires verification again. |
| Rotate a password or bot token | **Edit or replace secret → Save connection** | Cancels pending work on that connection, resets recipient verification and disables dependent routes. Recheck, reverify and review the rules. |
| Revoke local credentials | **Revoke stored credential** or **Disable relay → Remove credential and disable** | Removes the local credential, disables recipients and stops dependent routes. Also revoke obsolete secrets with their providers. |
| Stop receiving Notifications Center email | Open the **لغو اشتراک** link and confirm **تأیید لغو اشتراک** | Suppresses that address across the organization's Notifications Center. The confirmation page does not require login. Check legacy actions separately. |

The **Held deliveries** selector defaults to **Discard held messages**. Choose **Recheck and send eligible messages** only after reviewing the queued audience and scope. Resuming a paused existing rule can include eligible events since its last scan. Saving a replacement rule establishes a new activation time. Changes cannot recall submissions already received by a provider.

## Troubleshooting

| Symptom | Check first |
| --- | --- |
| Anonymous relay shortcut is missing | Confirm staff superuser status and active owner/admin membership in the selected organization. |
| Private SMTP host resolves but check fails | Enter the approved relay IP along with the certificate hostname. Confirm outbound routing from the worker, TLS mode and source IP approval. |
| Element: **The Matrix sender service is not running** | Check `docker compose ps matrix-worker`, `COMPOSE_PROFILES=matrix` and `MATRIX_SECRET_KEY`. Restart the service after changing `.env` or the certificate file. |
| Element: **This homeserver is not on the operator's approved list** | Compare `MATRIX_DESTINATIONS` with the certificate name, port, base path and every address that DNS returns. |
| Element: **This session already belongs to another app** | Ask for a new session that only Nightwatch uses. Do not copy a token from Element. |
| Element: the room asks for approval again | Read the reason on the room. Compare the members in Element before approving. If nobody expects the change, ask the room owner first. |
| Element: a member cannot read an alert | Ask the member to verify that session in Element. Earlier messages stay unreadable there. Later ones are readable. |
| Element: **The stored sender session is missing** or **does not match this database** | The state volume was lost, copied or restored. [Connect a new session](operations.md#restore-the-matrix-sender). |
| Certificate verification failed | Check hostname, validity and trust chain. Supply the public internal CA through the connection form when required. |
| STARTTLS unavailable | Verify the port and mode with the mail team. An implicit TLS port requires **Implicit TLS**. A plaintext-only relay needs a suitable TLS connector. |
| Connection passes but no verification mail arrives | Check the approved envelope sender, recipient restrictions, anti-spam quarantine and relay logs. Inspect the verification job in History. |
| Bot identity works but no chat message arrives | Verify the numeric ID, group permissions and that the chat was started. Check whether the bot was removed or blocked. |
| Recipient missing from Routing | Verify and enable the recipient. Check its allowed projects, connection pause state, project permissions, unsubscribe status and any disabled legacy email subscription for that address and project. |
| No matching CVEs | Run the same [selection preview](selection-ai.md#smart-cve-selection). Check the last successful import, selection mode, events, scope and missing scores. Existing history is not replayed for new rules. |
| No AI draft in Review | Confirm the reviewer assignment, project enrollment, AI budget and current prompt. For automation, look for a waiting decision for the same evidence. Check **AI Manager → Activity**. |
| A stable alert stays at **Waiting for the AI check** | Check the project enrollment, daily AI limit and **AI Manager → Output profiles**. The AI worker handles one check at a time, with Critical first. |
| A stable alert rule was paused | The model, wording, enrollment, recipient or limits changed. Check **Output profiles**, then preview and confirm the rule again. |
| Automation requires a reviewer on a factual pilot | Clear the updated daily analysis option and check each severity row, including new KEV. |
| Same recipient gets two messages | Compare project actions, basic Routing and Automation. Check whether different modes or schedules intentionally covered the same event. |
| Vazir is missing in an email | Test the configured public site from the recipient network. Check `/static/mailfonts/v16.1.0/Vazir.woff2` and `/static/mailfonts/v16.1.0/Vazir-Bold.woff2`. Clients that block downloaded fonts use local Vazir, Tahoma, Arial or a system sans serif. Plain text follows the mail app's own font settings. |
| Administrator access changed | The worker rechecks the connection operator's privileges. Have an eligible administrator review the identity and reconfigure the connection if required. |
| Notification key unavailable | Check that the web service and notification worker share the correct protected environment. Restore the original key from backup before attempting to reuse encrypted connections. |

### Acceptance checklist

1. **Local only.** Simulate seven days with no recipient. Record the matched count and inspect the chosen actions. No external send or generation is needed.
2. **Connection test.** With approved credentials, verify each identity and its System health row. No recipient message is needed for this step.
3. **Live pilot.** With explicit permission, send one verification code to a private mailbox or chat, enter the code and enable that destination. Confirm the code message arrived only where intended.
4. **Factual delivery.** Activate a narrow rule and compare a new eligible CVE against the decision, History and the received message.
5. **Reviewed delivery.** Compare an authorized private draft with the public evidence. Verify it stays private before approval. Approve only for the test destination and check the exact revision in History.
6. **Recovery.** Pause the pilot, inspect held jobs, confirm the desired resume behavior and review the audit trail before expanding the audience.

For regression tests from `web/`, use an isolated PostgreSQL test database. These suites simulate channels and exercise selection, routing, verification, retries, review, severity themes, email fonts and automation.

```sh
python manage.py test dashboards.test_selection dashboards.test_notify dashboards.test_automation dashboards.test_severity dashboards.test_mail_fonts dashboards.test_governance
```

For host setup, see [Notifications Center installation and upgrade](../NOTIFICATIONS.md#install-or-upgrade) and the [AI Manager operator guide](../AI-MANAGER.md).

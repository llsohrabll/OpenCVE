# Notifications Center

Open **Settings → Notifications** in the sidebar. An administrator can also use `/admin/notifications/`. Each organization has its own connections, recipients, project rules, reviews and delivery history. Existing OpenCVE project actions, Airflow SMTP and system incident alerts remain independent. Check for overlapping audiences before enabling a second delivery method.

## Automatic SMTP summaries for High and Critical CVEs

1. Enable Smart CVE selection on a subscribed project. Configure the [company relay](#anonymous-company-relay) or authenticated SMTP in **Notifications → Channels**. Verify and enable a recipient authorized for that project.
2. In **AI Manager**, pass the detailed sample and enable private previews. Under **Projects**, choose **Only generate drafts requested by active Notifications → Automation rules** and start automatic drafting for the project.
3. Under **Notifications → Automation**, click **Use High + Critical AI email preset**, choose the project and SMTP recipient, preview seven days and confirm both permissions. Each new matching High or Critical CVE requests a Persian summary. Delivery follows validation without a per-message approval step.
4. Monitor **Recent decisions**, **AI Manager → Activity** and **History**. A failed, flagged, conflicting or stale draft cannot trigger this email. Existing rules keep their behavior. [Full instructions and exceptions](docs/notifications.md#automatic-ai-email).

## Email typography

HTML emails and the notification preview use **Vazir 16.1.0** in regular and bold. The bundled Persian and Latin faces preserve Latin CVE IDs, versions and scores. The same font is used for project and scheduled mail, verification codes, invitations and system health messages.

The web service publishes the supplied WOFF2 and WOFF files under `/static/mailfonts/v16.1.0/`. Email links use the installation's `PUBLIC_URL`. Keep that HTTPS origin reachable from recipient networks and allow the public font responses through any reverse proxy. The links are shared across recipients and contain no recipient or message identifiers.

Mail applications that disable web fonts can use a locally installed Vazir, then Tahoma, Arial or the system sans-serif font. Plain text, inbox subject lines and chat messages use the recipient application's own typography. No font attachment, external font provider or SMTP setting is needed. The supplied font license and Roboto's Apache 2.0 license are packaged with the font files.

For an existing deployment, rebuild the web and Airflow images, collect static files and restart the web, notification, health, Airflow and Nginx services. Verify that both weight files load from the public URL and review a sample under **AI Manager → Message previews** before testing a mailbox.

## Level 5 · Intelligent automation

In **Notifications → Automation**, choose a project and preview seven days of Smart CVE selection. You can simulate without configuring a channel. It makes no provider or AI requests. The simulation shows the latest qualifying event per CVE, the projected action, the first 30 examples and the next daily and weekly windows in local time and UTC. It uses today's subscriptions and recorded recipient history. Counts are CVEs before deduplication or batching.

| Suggested rule | Action |
| --- | --- |
| New CISA KEV entry or Critical (9.0+) | Immediate factual notice, independent of AI |
| High (7.0–8.9) | Persian summary for human approval and the next daily report |
| Medium (4.0–6.9) | Weekly factual digest |
| Low, zero or unknown | Dashboard only |
| New remediation reference | Factual notice to a previous recipient only. A reference does not prove a patch is available. |
| Significant change after a previous delivery | Request an updated summary for approval. A new Critical crossing or KEV alert takes priority. |

1. Customize each severity and new KEV separately. Choose dashboard only, immediate facts, daily or weekly facts, or a reviewed summary delivered immediately, daily or weekly. The default report time is 08:30 in Asia/Tehran, with Monday for weekly reports. Quiet hours delay delivery unless you explicitly exempt immediate Critical and new KEV alerts.
2. Select a verified, enabled recipient authorized for that project. Only organization admins with project management permissions can enable a rule. Choose a reviewer with project access for reviewed AI actions. Review the simulation, authorize the destination and confirm within 15 minutes. A change to the previewed settings requires a new preview. Only future events qualify. One automation rule is stored per project and recipient. Replacing it cancels pending deliveries and requires another confirmation.
3. For automatic AI processing, separately enroll the project under **AI Manager → Projects**. Check **Only generate drafts requested by active Notifications → Automation rules** to exclude factual and dashboard-only items from new automatic AI calls. Existing Level 4 enrollments retain their scope. Pause and re-enroll to narrow them. Enable drafting before new events arrive. Reviewers can also request a private preview through an authorized AI administrator.
4. For reviewed actions, open **Review** to check each summary for the exact recipient. Approving after a report cutoff places the item in the next window. These actions require approval before delivery. The optional factual fallback requires a confirmed generation failure or recovery outage and at least 30 minutes of waiting. It rechecks at send time. An absent configuration, exhausted budget, held or rejected draft, or slow reviewer alone cannot trigger it.
5. Check **Recent decisions** for the selected action and **History** for delivery status, retry attempts and uncertain outcomes. Pausing an automation rule freezes its queued notifications. Recheck held messages or discard them on resume. Provider failures use the same bounded retries as Routing. An unknown receipt always needs manual reconciliation.

Smart CVE selection remains the first filter. Track new patch references, version changes, score crossings and withdrawals there to receive those events. A project can only notify a previously affected destination when the project, verified recipient and matching subscription remain authorized, with an accepted delivery in the 30-day history. Withdrawal corrections still check the last valid subscription if product tags disappear. Overlapping matches share equivalent dispatches for a canonical recipient and purpose. Independent legacy actions and differently scheduled routes may still deliver separately.

The existing AI and notification workers handle automation. No external scheduler or new tokens are required for the rule builder. Apply the bundled Django migrations when upgrading. Existing channels, routes and AI permissions are unchanged by installation.

## Severity colors

AI drafts and factual notifications use the catalog CVSS score for each CVE, including individual entries in a digest. Critical (9.0–10.0) is red, High (7.0–8.9) yellow, Medium (4.0–6.9) blue and Low (0.1–3.9) green. Zero scores, missing scores and withdrawn records have distinct neutral labels. CISA KEV is flagged separately.

HTML email uses a colored header. The subject, plain text, Telegram, Bale and Element include a colored symbol and a Persian label so the meaning is still clear on monochrome displays. Preview them in AI Manager or Notifications → Review. Colors have no effect on subscriptions, approval or delivery rules.

## Anonymous company relay

When the mail administrator authorizes delivery by source IP, no AD account, app password or SMTP login is needed. The connection still requires TLS. Ask the administrator to confirm the following before setting up the channel.

> Please confirm the relay DNS name on the certificate, the destination IP, the port and whether to use STARTTLS or implicit TLS. Which From address and test mailbox may we use? Please allow the outgoing IP you see from our notification worker, including any NAT, and confirm the permitted recipients and rate limits. If the certificate uses a private authority, please send the public PEM CA chain.

1. Use the company installation or a host with an approved route to the relay. As a staff superuser who is an active organization owner or admin, select **Settings → Notifications → Channels → + Anonymous relay**.
2. Enter the certificate name as **SMTP hostname or IP**. For a private relay, put the relay's destination address in **Relay IP**. The worker's source address belongs on the mail server allowlist.
3. Set **Port** and **Encryption** to the confirmed pair. The shortcut suggests port 25 and **STARTTLS required**. Leave **Authentication** on **Anonymous relay**. The credential fields are disabled. Fill in the approved **From address** and any required CA chain. A relay that only accepts unencrypted SMTP needs a TLS-enabled connector.
4. Choose **Save connection**, then **Check connection** and refresh. This tests the connection without sending mail. Follow steps 4–6 under [Set up a channel](#set-up-a-channel) to prove delivery to a single test mailbox before activating project alerts. A successful connection alone does not confirm relay permission.

No changes to the legacy Airflow SMTP variables are required.

## What to ask the mail team

You can forward this request to IT.

> Please provision a dedicated sender for our security monitoring application. We need the SMTP relay hostname that matches the TLS certificate, the port and required encryption, plus a relay IP for a private network. Can the application use SMTP AUTH with a dedicated username and app password, or must you approve the application server’s outbound IP for a restricted relay? Please provide the approved From address, sender display name, optional Reply-To, a test mailbox, distribution list permissions and rate limits. If the certificate uses an internal CA, please provide its public PEM certificate chain. Please deliver any password through our approved secret manager.

| Field in Channels | What to enter |
| --- | --- |
| Connection name | An internal label such as Security mail |
| SMTP hostname or IP | Prefer the relay certificate’s DNS name. An IP alone requires a matching IP certificate. |
| Relay IP | Enter the approved IP alongside the hostname for private mail servers. The worker connects directly to this IP and validates the certificate against the hostname. |
| Port and encryption | Common pairs are 587 with required STARTTLS or 465 with implicit TLS. Ports 25 and 2525 are also supported when the relay requires TLS. |
| Authentication | Choose username and password for SMTP AUTH. For IP authorization leave both fields blank. OAuth-only accounts require a compatible relay. |
| Sender | Enter the authorized From address, display name and optional Reply-To. Use ASCII credentials and mailbox addresses. The display name may be Persian. |
| Internal certificate authority | Paste only the public CA certificate chain in PEM format. Never upload a private key. |

The worker needs a network route to the relay. Restrict its egress to approved destinations. An internal relay may require a company network or VPN. SMTP checks verify TLS and, where configured, authentication. Only the separate verification email exercises the sender and recipient permissions.

## Set up a channel

1. Select the intended organization. An active owner or organization admin can manage bot connections. SMTP setup also requires an active staff superuser. Open **Channels → Add connection** beside the desired provider.
2. Enter the mail details above, or create a bot with the provider’s BotFather and enter its own Bot Token. Start a private chat or give the bot permission to post to the group or channel. Keep each token in its own connection.
3. Save, then select **Check connection**. Refresh the status. For a bot, compare the returned identity with the intended bot. The worker calls `getMe` without posting. For mail it checks the relay without submitting mail. After this first check, periodic checks run about every 15 minutes.
4. Save a recipient alias, one mailbox or one chat ID, and the allowed projects. Enter a numeric ID with its leading minus sign if present, or a supported `@channel` username. The bot stores the stable numeric ID from the receipt after verifying the response.
5. Check the exact destination and explicitly select **Send verification code**. This sends a synthetic Persian test without a CVE. Refresh and enter the six digits within ten minutes. Five incorrect attempts invalidate a code. After verifying, choose **Enable recipient**.
6. Start with one private test recipient. Enable a project policy in **Smart CVE selection**, then open **Routing** and explicitly authorize a rule. Verification alone does not start project alerts.

Bot calls use outbound HTTPS on port 443 to [Telegram](https://core.telegram.org/bots/api#getme) at `api.telegram.org` or [Bale](https://docs.bale.ai/) at `tapi.bale.ai`. No incoming webhook is needed. Keep full bot API URLs out of HTTP traces and proxy logs because the path contains the secret.

## Encrypted rooms in Element

Element · Matrix is optional and off by default. It runs in its own `matrix-worker` service with its own image, key and approved homeserver list, and it only sends encrypted messages. Ask the Matrix administrator for a dedicated sender account, a new session, the homeserver's name and IP, and the internal ID of an invite-only encrypted room. Then follow [Element · Matrix](docs/notifications.md#element--matrix).

```sh
python3 deploy.py matrix-key
# In .env: MATRIX_DESTINATIONS="matrix.example.org:443=10.20.30.40" and COMPOSE_PROFILES=matrix
python3 deploy.py validate
python3 deploy.py build
python3 deploy.py up
docker compose ps matrix-worker
```

Run exactly one `matrix-worker`. Never copy or back up its `matrix-state` volume. A restored installation needs a [new sender session](docs/operations.md#restore-the-matrix-sender).

## Choose a rule

Project managers need notification view and manage permissions plus automation manage permission. Choose one project, an approved recipient, the priority and a time zone. The default is Asia/Tehran. Quiet hours can cross midnight. Critical means CVSS 9.0 or above. KEV refers to the CISA catalog.

| Mode | When it sends |
| --- | --- |
| Immediate factual alerts | New qualifying project events, usually picked up in a few minutes after catalog import. No AI call is required. |
| Daily factual digest | The next selected local digest time outside quiet hours. One email groups up to 20 items. Bot messages group up to three. Larger digests split automatically. |
| Approved AI summaries | An organization administrator assigns a project manager. Generate a project preview or enroll a project in [automatic drafting](AI-MANAGER.md#automatic-persian-drafts). The assigned reviewer compares the public evidence with the Persian draft on **Review**. Approval queues just that version for the chosen recipient. |

Automatic generation is off by default. Drafting alone never approves a message. The longer internal analysis stays inside OpenCVE. You can inspect each channel’s wording, reject or edit with a reason, or request a new preview as an authorized site administrator. Edited text needs fresh approval. Automatic factual rules start at activation and use the existing subscription and event selection logic. They do not import historical alerts. An active factual rule tracking withdrawals checks prior recipients even if a withdrawn record loses its product tags. This depends on the retained delivery history and current permissions. Save a route again after changing its selection policy.

## Monitor and recover

- **System health** reports provider status, check time, latency, last success, enabled recipients and worker heartbeat for the selected organization. Unconfigured connections make no requests. A result becomes stale after 35 minutes. Availability does not imply inbox placement or that someone read a message.
- **History** filters by project, CVE, UTC date, alias and state. Accepted means the provider acknowledged the request. Completed delivery records are retained for 30 days. Uncertain outcomes remain until reconciliation. Look at individual attempts before retrying.
- Confirmed temporary delivery failures retry after roughly 1, 5 and 20 minutes with jitter and provider rate limits. An interrupted submission is marked uncertain. Check the provider or recipient, record the outcome as an administrator and retry only a confirmed failure. Each destination is independent.
- Pausing holds pending deliveries. On resume choose to discard held messages or recheck them. Editing a connection or target cancels pending deliveries and requires verification again. Revoke a compromised credential with the provider as well as removing the local credential. Replace a credential before resuming.
- The email unsubscribe link opens a confirmation page. Confirming suppresses the mailbox across this organization’s Notifications Center. Existing project actions keep their own controls.

## Install or upgrade

Fresh installs using `python3 deploy.py init` generate an independent `NOTIFY_SECRET_KEY`. It is passed to the web application and notification worker. Back up the database and protected `.env` together. The key is required to decrypt credentials. Protect the database separately because recipient addresses and relay settings are stored there.

For an existing installation, take a backup, update the checkout and run these commands from its root.

```sh
python3 deploy.py notifications-key
python3 deploy.py validate
python3 deploy.py build
python3 deploy.py up
python3 deploy.py check
docker compose ps notification-worker
```

The key command preserves an existing entry. Restore the original key if it was lost. Keep the public site URL on HTTPS so links work from recipient networks. Run one notification worker per installation. The application stores the queue in PostgreSQL. There is no bot or SMTP password to put in Compose for this center.

For a local test deployment with an isolated PostgreSQL test database, run `python manage.py test dashboards.test_notify` from `web/`. The suite simulates all three providers. `dashboards.test_matrix` covers the Element pages, and `dashboards.test_matrix_sender` runs only in the `matrix-worker` image. Complete acceptance with a real internal mailbox and two private test chats before broad rollout.

# Notifications Center

Open **Settings → Notifications** in the sidebar. An administrator can also use `/admin/notifications/`. Each organization has its own connections, recipients, project rules, reviews and delivery history. Existing OpenCVE project actions, Airflow SMTP and system incident alerts remain independent. Check for overlapping audiences before enabling a second delivery method.

## Severity colors

AI drafts and factual notifications use the catalog CVSS score for each CVE, including individual entries in a digest. Critical (9.0–10.0) is red, High (7.0–8.9) yellow, Medium (4.0–6.9) blue and Low (0.1–3.9) green. Zero scores, missing scores and withdrawn records have distinct neutral labels. CISA KEV is flagged separately.

HTML email uses a colored header. The subject, plain text, Telegram and Bale include a colored symbol and a Persian label so the meaning is still clear on monochrome displays. Preview them in AI Manager or Notifications → Review. Colors have no effect on subscriptions, approval or delivery rules.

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

For a local test deployment with an isolated PostgreSQL test database, run `python manage.py test dashboards.test_notify` from `web/`. The suite simulates all three providers. Complete acceptance with a real internal mailbox and two private test chats before broad rollout.

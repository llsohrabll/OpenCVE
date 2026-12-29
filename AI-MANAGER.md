# AI Manager

Open **Administration → AI Manager** at `/admin/ai-manager/`. Use an active staff superuser who has accepted an owner or admin membership in the selected organization. Each organization has one independent connection, credential, prompt history, activity log and quota.

**Level 4 adds opt-in Persian drafting.** Checks, individual previews and automated drafting run on `ai-worker`. Project selection alone does not authorize inference. The AI worker cannot send messages or read Airflow report credentials. To deliver a reviewed preview, set up a recipient and an assigned reviewer in the [Notifications Center](NOTIFICATIONS.md). The normal CVE pipeline runs without AI. The [automatic email preset](docs/notifications.md#automatic-ai-email) also supports explicitly authorized High and Critical alerts.

## Prepare a destination

1. Confirm with the AI owner which public CVE data may be processed. Obtain the exact model ID, API base path, HTTPS port, approved IP address, TLS certificate chain and a scoped Bearer token. Keep the token out of Git, shell commands and chat.
2. On upgrades, back up PostgreSQL and the protected `.env`. Run `python3 deploy.py ai-key` in the updated release directory to append a new encryption key if absent. New installations create this key during `init`. Retain `AI_SECRET_KEY` with the protected backup. Loss of the key requires re-enrollment. Keep it separate from the Airflow key.
3. In the protected `.env`, set `AI_DESTINATIONS` to an exact allowlist. It is empty by default. Choose the appropriate form below, using your own values. For multiple entries, separate them with spaces inside one quoted value.

| Connection form | Example environment setting |
|---|---|
| Domain, optional matching IP | `AI_DESTINATIONS="model.example.org:443/v1=10.4.0.8"` |
| IPv4 only | `AI_DESTINATIONS="10.4.0.8:8443/v1=10.4.0.8"` |
| IPv6 only | `AI_DESTINATIONS="[fd00::8]:443/v1=fd00::8"` |

Use lowercase names and canonical IPs. Approve every DNS answer individually. An IP-only connection needs a certificate valid for that IP. For an internal CA, place its public PEM bundle at `docker/ai-trust/ca.crt` with read access for the container user. Keep private keys outside this directory. Use an approved HTTPS gateway if the model only speaks HTTP. Restrict outbound access at the network layer as well.

4. On an existing installation, rebuild and start the updated services. The installer applies `dashboards.0005_ai_manager` through `dashboards.0008_persian_intelligence` and collects static assets. Keep the same Compose project name and database volumes.

```sh
python3 deploy.py validate
python3 deploy.py build
python3 deploy.py up
python3 deploy.py check
docker compose ps ai-worker webserver
```

For later allowlist or CA changes, recreate `webserver` and `ai-worker` with the updated configuration. The worker must be able to resolve and reach the destination from its own Docker network. A company-only private IP requires a network route from the deployment.

## Edit the system prompt

Open **Prompt & preview** to read or edit the Persian system message, even before setting up a connection. New organizations start with the [Persian email prompt](web/dashboards/ai/prompt_fa.txt). Upgrades keep your organization's existing versions. To adopt a newer default, paste it into the editor and save it as a new version. Add a reason and select **Save new version**. The next sample sends that exact text as the system message and a separate JSON record as the user message. Keep the required JSON keys and supply one evidence reference for each action. Editing pauses previews until a sample passes and an administrator enables them again. To audit a draft later, open its saved system message in **Activity**.

## Verify the connection

Under **Connection**, enter the name, domain or IP, port, base path, model ID and token. The default profile uses the [model list](https://developers.openai.com/api/reference/resources/models/methods/list) and [chat completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create). Use `/v1` for standard deployments. The form displays the final chat URL. The worker always uses HTTPS and a Bearer header.

For a router, enter its advertised name in **Model or combo ID**. Leave **Expected response model ID** blank if the names match. If the gateway returns an underlying model instead, confirm the exact ID with the operator and enter it here. A different ID will fail verification. **Provider default** omits the reasoning parameter. Select an explicit effort only when supported by the gateway. Set a timeout of 5 to 220 seconds for the entire call. Longer deadlines can help slow models. A gateway may still close a connection before the first byte arrives.

Chat requests set `stream: true`. The worker reads server-sent events until `[DONE]`, checks the returned model ID, joins assistant text and validates the complete Persian JSON document. The admin panel reports progress without displaying partial text or internal reasoning. A gateway that answers the same request with a single JSON completion also works. A disconnected stream is rejected without an automatic replay. The model-list check continues to use JSON.

The Persian prompt asks for the component, vulnerability class, prerequisites, execution context and a supported remediation. It distinguishes a feature's default setting from the range of affected versions. Review each conclusion against the advisory before using the draft.

- **Check connectivity** tests the approved address, TCP, certificate trust and the authenticated model list. A listing alone cannot make the connection ready. If the gateway omits the model-list operation, use **Run sample** directly.
- **Run sample** sends the active system prompt and a fictional advisory. It requires the configured response ID and validates a Persian JSON draft. Invalid structured output may trigger one additional billable attempt. No raw gateway errors are displayed. One check or sample may run per minute. Three failed checks pause new calls for five minutes before one recovery check.
- **Enable for this organization** appears after a successful sample. Enabling permits individual confirmed previews. Pausing stops new previews. Editing a connection or prompt requires another successful sample.
- **Replace token** stages the replacement. A successful sample promotes it. Discarding a failed replacement retains the previous local credential. **Revoke local access** removes both credentials here. Revoke obsolete tokens with the provider too. Changing the host, port, IP or path requires a new token binding.

The allowlist and numeric connection checks are independent of form validation. Redirects, mixed unapproved DNS answers, loopback and link-local destinations are rejected. See [OWASP guidance on outbound request validation](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Automatic Persian drafts

Open **Administration → AI Manager**. Each organization starts with automatic processing off. The generation worker has no channel credentials. Notifications requires a verified recipient and an authorized route. The default AI routes require human review. For unattended SMTP, authorize a dedicated [High and Critical rule](docs/notifications.md#automatic-ai-email).

1. In **Prompt & preview**, inspect the editable system prompt. On an existing installation, expand **Recommended Persian intelligence prompt** if shown. Save the new version after checking your custom instructions. Your prior versions remain available. A custom prompt must also return `analysis_fa` with its own evidence IDs for automatic drafting. Older prompts still support individual short previews.
2. Configure and verify the destination under **Connection**. Run a synthetic sample. Check the detailed Persian analysis appears, then enable private previews.
3. In **Smart CVE selection**, configure a subscribed project as **Selected matches** or **All matches**. Use **Compare matches** to estimate volume. Off, empty, disabled and preview-only projects stay excluded.
4. Return to **AI Manager → Projects**, expand **Review and enable** for one pilot project, check its destination, rule and daily allowance, then confirm **Start automatic drafts**. The signed confirmation expires in 15 minutes. A sample or a project selection rule never enrolls a project by itself.
5. The existing worker checks for new matches every few minutes after catalog import. It prioritizes KEV, then Critical, then other eligible events. It uses a saved scan time and rechecks the previous 26 hours for late arrivals. Activation and reactivation begin with new events only. Waiting matches expire after 30 days. The per-organization daily budget resets at midnight UTC. Additional records wait for the next window. One model attempt may retry once if the output fails validation.
6. In **Persian intelligence**, search by CVE ID and compare the affected products, versions, impact, remediation, uncertainty and evidence IDs. CVSS, EPSS, KEV and official links come from the application. The worker reads locally available CVE Program CNA version ranges, solutions and workaround excerpts. It omits ambiguous ranges and keeps reference URLs out of model input. A reference tagged as a patch does not prove which version fixes the issue. Verify the vendor advisory before acting.
7. For overlapping subscriptions the worker stores a project-specific association with a validated draft when organization, destination revision, prompt and evidence match. It makes no second model call. No project names or other projects’ routing settings are inserted into the text.
8. The analysis view and reviewer screen show the Persian technical assessment internally. **Email** contains the concise summary, risk data, actions and official references. **Telegram** and **Bale** use the short Persian alert. In reviewed routes, **Notifications → Review** approves each message and destination. For automatic SMTP the signed route authorizes one verified recipient, and a raised review flag blocks the message. Model text cannot authorize sending. Automatic factual alerts and digests retain their own independent controls.

**Pausing and recovery.** Pause one project in **Projects** or pause the organization from **Connection**. Waiting matches are discarded and in-flight automatic results are canceled locally. A request that already reached the provider cannot be recalled. Changes to the selection policy, subscription scope, prompt or endpoint require fresh approval. Inspect failures and held responses in **Activity**. Correct the issue and run a sample before restarting a paused connection. Recheck a changed record with a fresh preview. The system checks syntax, cited fields, numeric consistency and common unsupported claims. Reviewers remain responsible for technical accuracy.

**Upgrades.** Back up the database and protected `.env`. Use the same Compose project, run the build and startup commands above, then confirm `docker compose ps webserver ai-worker notification-worker`. The two workers need read-only access to the same catalog and CVE Program checkout as the web service. The supplied Compose file sets those paths. No extra service or token is needed beyond the configured AI destination.

## Preview a project CVE

1. In **Projects**, choose **View rule**. In Smart CVE selection save **Selected matches** or **All matches**. Off and Preview only remain excluded. Compare the last 30 days to find a qualifying CVE.
2. Under **Prompt & preview**, select that project, enter the CVE ID and choose **Inspect locally**. Verify the outgoing JSON, model, active prompt and organization. The evidence includes the public advisory title, description and attack vector label from the selected CVSS rating. This lets the model distinguish an explicit RCE classification from a network-accessible issue. Project names, private assets, comments and recipients are excluded. The confirmation expires after ten minutes.
3. Choose **Send to model** only if approved. Check **Activity** for the result, failure stage, check ID, elapsed time, validation outcome and remaining budget. The default is 25 distinct real CVEs per UTC day per organization. The worker accepts one outstanding call per organization. Repeated successful previews with identical evidence and settings are blocked across projects. A second project never grants access to the original project’s private settings.
4. Review the Persian draft beside the public record. The validator checks schema, lengths, identifiers, references, markup and numeric consistency. A valid citation proves the evidence ID exists. A human must still verify the claims, translation, versions and remediation. Invalid output is held. A changed record or rule can hide an older draft.
5. The prompt editor keeps each version, author, reason and sample outcome. Restoring an older prompt creates a new revision. Never paste passwords or internal information into the prompt.

**Data retention.** PostgreSQL stores the encrypted token, versioned prompts, run metadata and validated drafts. Request bodies, authorization headers and raw provider errors are excluded from activity logs. Protect the database and backups. Review the AI provider's own retention policy before activation.

Run `python manage.py test dashboards.test_ai dashboards.test_ai_streaming dashboards.test_selection dashboards.test_intelligence dashboards.test_notify` using an isolated PostgreSQL test database. Tests include a temporary TLS endpoint and generated credentials. No company model is required.

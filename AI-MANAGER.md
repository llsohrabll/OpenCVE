# AI Manager

Open **Administration → AI Manager** at `/admin/ai-manager/`. Use an active staff superuser who has accepted an owner or admin membership in the selected organization. Each organization has one independent connection, credential, prompt history, activity log and quota.

**Level 2 is for deliberate previews.** Checks and previews run on `ai-worker`. Project selection does not automatically schedule inference. The AI worker cannot send messages or read Airflow report credentials. To deliver a reviewed preview, set up a recipient and an assigned reviewer in the [Notifications Center](NOTIFICATIONS.md). The normal CVE pipeline runs without AI. A model response always needs a human review.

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

4. On an existing installation, rebuild and start the updated services. The installer applies `dashboards.0005_ai_manager` and `dashboards.0006_ai_routing` and collects static assets. Keep the same Compose project name and database volumes.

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

## Preview a project CVE

1. In **Projects**, choose **View rule**. In Smart CVE selection save **Selected matches** or **All matches**. Off and Preview only remain excluded. Compare the last 30 days to find a qualifying CVE.
2. Under **Prompt & preview**, select that project, enter the CVE ID and choose **Inspect locally**. Verify the outgoing JSON, model, active prompt and organization. The evidence includes the public advisory title, description and attack vector label from the selected CVSS rating. This lets the model distinguish an explicit RCE classification from a network-accessible issue. Project names, private assets, comments and recipients are excluded. The confirmation expires after ten minutes.
3. Choose **Send to model** only if approved. Check **Activity** for the result, failure stage, check ID, elapsed time, validation outcome and remaining budget. The default is 25 distinct real CVEs per UTC day per organization. The worker accepts one outstanding call per organization. Repeated successful previews with identical evidence and settings are blocked across projects. A second project never grants access to the original project’s private settings.
4. Review the Persian draft beside the public record. The validator checks schema, lengths, identifiers, references, markup and numeric consistency. A valid citation proves the evidence ID exists. A human must still verify the claims, translation, versions and remediation. Invalid output is held. A changed record or rule can hide an older draft.
5. The prompt editor keeps each version, author, reason and sample outcome. Restoring an older prompt creates a new revision. Never paste passwords or internal information into the prompt.

**Data retention.** PostgreSQL stores the encrypted token, versioned prompts, run metadata and validated drafts. Request bodies, authorization headers and raw provider errors are excluded from activity logs. Protect the database and backups. Review the AI provider's own retention policy before activation.

Run `python manage.py test dashboards.test_ai dashboards.test_selection` using an isolated PostgreSQL test database. Tests include a temporary TLS endpoint and generated credentials. No company model is required.

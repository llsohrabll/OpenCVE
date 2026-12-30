# Offline sign-in protection · 1.2.0-rc.1

This candidate introduces local verification for browser sign-in. It also includes a separate [private advisory rehearsal](baseline.md). Full Level 8 qualification remains open. Production issuer feeds, enterprise rollout and new message destinations are outside this candidate.

## Sign in

1. Open **Sign in**. Choose **Start security check** for digits or **Use pictures** for a sequence of six objects.
2. Enter the digits from left to right or choose each pictured object. **Listen** plays the same prompt locally. Select **Use 20 minutes for the next check** before requesting a fresh challenge if you need more time. The ordinary lifetime is two minutes.
3. Enter your username or verified email and password. Sign in, then finish the usual MFA step when enrolled. Without JavaScript, start or refresh the check before typing the password.
4. After an expired or rejected check, request a new one. On a pause, wait for the displayed interval. Repeated blocked attempts do not extend an existing pause.

An unsubmitted page visit never creates a challenge. The security check reduces automated pressure. It cannot prove a person's identity. Preserve MFA and restrict who can access administrative pages.

## Upgrade a retained installation

Use the [full backup and upgrade procedure](../installation.md#safe-upgrade-and-rollback). Keep an independent administrative recovery session while verifying the upgrade. In the new checkout, use the following before validation.

```sh
python3 deploy.py airflow-key
python3 deploy.py login-key
python3 deploy.py validate
```

Fresh initialization provisions the independent verifier key. The upgrade command preserves the existing key or adds a new one. Only the web service receives it. Keep the updated environment file in protected backups. Avoid publishing resolved Compose settings, session material, provider credentials or test logs.

The web service requires the configured key and the new users migration. Deploy the migrations and web code together. Drain older web instances before reopening traffic. Each Gunicorn parent creates a fresh challenge generation before forking workers. A restart retires outstanding challenges, while the separate account windows remain stored in PostgreSQL. This deployment supports one Gunicorn parent. Coordinate a shared generation before introducing multiple replicas.

## Verify the installation

Run `docker compose exec -T webserver python manage.py verify_login_protection`. This checks local media, the key, shared clock and storage without a credential decision. In **Administration → System health**, inspect **Sign-in protection** for freshness, configuration, local renderer, shared store, clock and pending counts. The ordinary web probe checks page availability separately. Missing readiness triggers a private incident.

Use synthetic accounts on a disposable database for the automated suite. The account flow uses a separate test database. Never submit live staff credentials through an automated harness.

```sh
docker compose run --rm --no-deps -T -e OPENCVE_WEB_BASE_URL=http://testserver webserver python manage.py test users.test_login_policy users.test_admission users.test_challenge_media --noinput
```

## Entry points and policy

| Entry point | Enforcement | Review owner |
| --- | --- | --- |
| `/login/` and `/settings/login/` | Shared Django admission before password verification, then allauth email and MFA stages | Identity |
| `/admin/login/` | Redirects safe GET requests to the protected login. No separate staff password handler. Staff and superuser checks remain on protected pages. | Identity and operations |
| `/settings/reauthenticate/` | Signed-in user, fresh purpose-bound check and the same account capacity | Identity |
| MFA continuation | Existing allauth session, MFA verification and limits remain separate | Identity |
| Legacy API v1 Basic | Shared password capacity and no browser session. Prefer scoped tokens. | Integration owner |
| Organization tokens and existing sessions | Existing authorization and project scope | Integration owner |
| Password changes within a session, remote identity providers and Airflow | Their existing separate controls. No new public registration or password reset flow. | Service owners |

Only the configured Compose gateway may set the client address used by the shared budgets. The internal proxy overwrites the forwarded address. Configure the external TLS peer using the installation guide. Review network capacity for shared offices and VPN users.

| Control | Candidate setting |
| --- | --- |
| Open forms | Three per session, one live handle per form |
| Issuance | Six requests per minute per session |
| Incorrect check | Five failures within five minutes pause that session for 60 seconds |
| Password pressure | Five failures within 15 minutes start a 60-second pause. Each further eligible failure doubles it, up to 15 minutes. Ten failures block further evaluation until both the rolling count and pause permit it. |
| Pending credential evaluation | One per account with a 90-second lease. Expired work consumes one failure slot. |
| Source and system budgets per minute | Issue 60 / 600, submit 120 / 1,200, password reservation 60 / 600 |
| Existing gateway | Login POST rate 10 per minute with burst six, independent of application limits |

Only final sign-in clears the matching account failure history. Switching the prompt, refreshing, passing a challenge or reaching pending MFA never clears shared account pressure. Failed challenges do not spend a user's password budget.

## Recovery and evidence

If admission is unavailable, check the verifier command, deployment key, database migration, clock, [bundled audio manifest](../../web/users/challenge_assets/SHA256SUMS.txt) and web image. Use the reviewed deployment package to restore missing assets. A fresh key invalidates outstanding checks. Restart the web service after restoring a database so in-flight handles cannot return. Preserve the original protected settings and rollback snapshots. Keep access restricted if a rollback would remove enforcement.

The automated tests use a private PostgreSQL database and synthetic identities. Confirm production-scale timing distributions, assistive technology usability with actual users, TLS ingress, restore rehearsal and operator sign-off separately. Keep the prior stable release until the candidate is qualified.

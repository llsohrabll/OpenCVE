# Nightwatch · P0 baseline and private advisory rehearsal

This increment provides a reproducible PostgreSQL exercise for the current inventory, permissions and notification defaults. It also introduces a **local-only replay adapter** for the fictional Northstar issuer. Applying the additive migration creates five empty tables. New partitions start disabled. No scheduled task or HTTP route creates or activates one. No operator credentials, vendor request, AI call, message or production import is needed.

## Run the checks

Use a disposable checkout, separate PostgreSQL database and isolated broker with synthetic settings. The following command runs inside the existing [clean installation workflow](../../.github/workflows/verify.yml) environment after the database and application have started. Keep production credentials and unrelated databases out of this lab.

```bash
docker compose run --rm --no-deps -T \
  -v "$PWD/scheduler:/app/opencve/scheduler:ro" \
  -e OPENCVE_WEB_BASE_URL=http://testserver \
  webserver python manage.py test \
  dashboards.test_remediation_baseline dashboards.test_remediation \
  dashboards.test_remediation_proof --noinput -v 2
```

Django creates and destroys its own test database. The test login fixtures bypass the interactive login screen to verify **already authenticated** memberships independently of CAPTCHA. A 404 for another project's inventory batch or asset link is an expected result.

## Repeat the comparison against 1.1.0

1. Prepare a separate disposable checkout of [1.1.0 at b20edf2](https://github.com/llsohrabll/OpenCVE/commit/b20edf2173b4b6ce8ba914320a5ef5b3843d52c7). Use a separate Compose project and database.
2. Copy only [test_remediation_baseline.py](../../web/dashboards/test_remediation_baseline.py) and [the two fixture JSON files](../../web/dashboards/remediation/fixtures/) into the same relative paths in that temporary checkout. Do this before building the image. Keep 1.1.0 application code and migrations unchanged.
3. Run the command above with **only** the `dashboards.test_remediation_baseline` label against both images. Keep both test logs. Compare the same [expected results](../../web/dashboards/remediation/fixtures/expected.json).
4. Run all three labels on the candidate. Confirm the new tables remain empty outside the test database. Preserve failed attempts, fixture digests, commit and environment in the release evidence.

The original 1.1.0 checkout and candidate each passed all three shared baseline tests in an isolated local Django and PostgreSQL exercise. The candidate also passed 15 replay, access and recovery tests and five scoped assessment tests. These results cover the scenarios below. Docker release qualification, the browser login suite, publisher authentication, production product semantics and a live pilot have separate evidence requirements.

| Check | Expected result for the frozen fixture |
| --- | --- |
| BAS-01 | Two CSV imports use the same product. The North owner sees A–E. The South owner sees F. A North viewer sees zero, then five after the project grant, then zero after revocation. Foreign asset and batch links are unavailable. |
| BAS-02 | One catalog entry, five representative route names, authenticated inventory and attention pages, 2/7/30-day deadlines, and six default severity or KEV decisions agree. No dispatch is created. |
| BAS-04 | Only a registered model, branch and platform can report capability C4. A separate branch remains C2. Unknown model, platform or branch yields C0. C4 requires a named proof source and does not prove any installation fixed. |
| BAS-06 | Synthetic private revisions require both an active organization membership and access to the matching active project. Another organization, an anonymous user and a revoked member cannot retrieve the records. The public overview contains no private citation. |
| BAS-09 | Pinned inputs reproduce the same six imported installations, source revisions, scope and expected labels. An edited fixture fails its digest check until reviewed. |

## Fixture provenance and decisions

The synthetic inputs are [relay.json](../../web/dashboards/remediation/fixtures/relay.json). The expected answers live in a separate file and were transcribed from the worked example in revision 4, chapter 08. The test module pins SHA-256 digests of the UTF-8 bytes with LF line endings. Independent review of the business labels remains open.

| Installation | Required interpretation after revision 2 |
| --- | --- |
| A | The covered branch needs a package update. |
| B | The package is installed but the prior service version is still active. |
| C | The separate branch has no published remedy. |
| D | Supplier identity remains unresolved. |
| E | The fictional issuer explicitly excludes this test platform. |
| F | The other organization's installation is invisible in North. |

## Rehearse a vendor-only correction

The [scoped proof policy](../../web/dashboards/remediation/proof.py) recognizes only the fictional Northstar Relay package, two approved platform branches and an explicit issuer exclusion. It joins authorized inventory to a committed publisher revision and scoped collector observations. A later superseding revision replaces the earlier one before branch matching. Unknown packages and unsupported release versions remain unverified. A manual claim cannot take the place of evidence for the installed package and active service.

The [timeline test](../../web/dashboards/test_remediation_proof.py) computes every result from the source revisions and observations. It uses the frozen answers only for comparison.

| UTC | Event | Verified / exposed | Verified / actionable |
| --- | --- | --- | --- |
| 09:00 | Import the baseline silently | 0/3 | N/A |
| 10:00 | Only the advisory changes. A and B have an applicable action. | 0/3 | 0/2 |
| 10:05 | Repeat the same revision without a new action | 0/3 | 0/2 |
| 11:00 | B is now running the corrected package | 1/3 | 1/2 |
| 12:00 | A has a manual claim only | 1/3 | 1/2 |
| 12:10 | A has trusted active proof | 2/3 | 2/2 |
| 13:00 | Withdraw the remedy and require review for A and B | 0/3 | N/A |
| 14:00 | Compare the replay to the original immutable results | 0/3 | N/A |

This exercise covers PRF-01 through PRF-06, plus targeted release, freshness, source trust, conflict, regression and replay scenarios. It groups changes for local comparison only. The rollback test rewinds a disposable PostgreSQL savepoint, then processes observations in reverse arrival order. Retained snapshots are immutable in-memory values. Qualifying a production collector, additional ecosystems, durable snapshot storage, recipient authorization, real delivery and full backup recovery requires separate work.

## What replay verifies

[AdvisoryPartition](../../web/dashboards/remediation/models.py) binds an organization, access project, source and scope. [The replay module](../../web/dashboards/remediation/replay.py) acquires a five-minute lease and increments a fencing token. Each run stages one bounded, ordered full index. Publication commits immutable revision records, per-revision invalidation jobs and the cursor in one transaction. Validation failures retain only a controlled reason code in diagnostics. An incomplete listing never advances the current cursor. Reviewers can inspect earlier authorized revisions separately from current eligibility.

| Specification | Scope of local evidence |
| --- | --- |
| SRC-01/02/03 | Two-page import, duplicate replay, staged interruption, overlap and resume with unchanged previous coverage. |
| SRC-05 | This local adapter always requires a complete read. Uncached or changed-scope state cannot renew coverage. |
| SRC-07/08 | Simulated credential or signature failures quarantine and pause the source. Real issuer verification is outside the fixture adapter. |
| SRC-09/10 | A strict JSON format, media, field, record and byte limits reject unsupported semantics and XML. No secondary resources are fetched. |
| SRC-11/12 | Distinct PostgreSQL connections exercise an expired lease, committed job recovery and competing consumers. One consumer records an invalidation. An additional transaction test covers interrupted publication. |
| SRC-13/14 | A full-index correction with an earlier issuer time includes both old and new scopes. Omission retains history and blocks current processing until a complete index returns. Explicit withdrawal remains a new revision. |

The job consumer records **candidate asset IDs within the source's project**. It deliberately over-selects the product until separate matching and installation-proof work is qualified. A disabled, paused, incomplete, mismatched or six-hour-stale source cannot process more jobs. The fixture accepts only synthetic Northstar data. Keep live publisher connectors, external credentials and outbound delivery disabled until separately reviewed.

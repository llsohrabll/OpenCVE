"""One durable, permission-checked AI job at a time per organization."""
import time
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from authorization.policies import get_active_membership, is_org_admin_or_owner
from authorization.querysets import accessible_projects
from dashboards import selection
from . import analysis, contract, stable, transport
from .models import AIEndpoint, AIRun

State = AIRun.State
Kind = AIRun.Kind
ACTIVE = (State.QUEUED, State.RUNNING)
CHECKS = (Kind.CHECK, Kind.SAMPLE, Kind.RECOVERY)
METERED = (Kind.PREVIEW, Kind.STABLE)


class Canceled(Exception):
    pass


def manager(user, org):
    if not (user and user.is_active and user.is_staff and user.is_superuser and org):
        return False
    membership = get_active_membership(user, org)
    return bool(membership and is_org_admin_or_owner(membership))


def ready(ep):
    return bool(ep.verified and ep.credential and not ep.pending and ep.verified == transport.signature(ep))


def spent(ep):
    return ep.runs.exclude(origin="shared").filter(kind__in=METERED, created_at__gte=now().replace(
        hour=0, minute=0, second=0, microsecond=0)).values("cve_id").distinct().count()


def budget(ep):
    return max(0, ep.daily_limit - spent(ep))


def public_record(user, ep, project_id, cve_id, revision=None, *, since=None):
    if not contract.IDENTIFIER.fullmatch(cve_id):
        raise Canceled("Enter a valid CVE ID.")
    qs = accessible_projects(user, ep.organization).filter(active=True).select_related("selection_policy")
    p = next((p for p in qs if str(p.pk) == str(project_id)), None)
    policy = getattr(p, "selection_policy", None)
    if not policy or policy.mode not in ("selected", "all") or revision and policy.revision != revision:
        raise Canceled("Select a project with an enabled selection rule.")
    end = now()
    start = end - timedelta(days=30)
    if since is not None:
        start = max(start, since)
    if start >= end:
        raise Canceled("No qualifying event since activation.")
    rows = selection.select([p], start, end, preview=since is None, cve_id=cve_id).rows
    if not rows:
        raise Canceled("No qualifying event in the last 30 days under the current selection rule.")
    public = analysis.enrich(rows[0].cve)
    if not public["evidence"][0]["excerpt"]:
        raise Canceled("This CVE has no public description to review.")
    return p, public


def event(ep, actor, note):
    return ep.runs.create(actor=actor, kind=Kind.CONFIG, revision=ep.revision,
                          prompt_version=ep.prompt_version, state=State.OK, note=note, finished_at=now())


def invalidate(ep):
    from .automatic import stop_all
    stop_all(ep)
    ep.enabled = False
    ep.verified = ""
    ep.revision += 1
    ep.save()


def reuse_key(project, record):
    from dashboards.notify.smart import material
    from dashboards.selection import rules_for
    threshold = rules_for(project)["epss"]
    probability = (record.get("epss") or {}).get("percent")
    band = None if threshold is None else [str(threshold), probability is not None and probability >= float(threshold)]
    return contract.digest([material(record), band])


def enqueue(ep, actor, kind, project=None, record=None, *, regenerate=False, origin="manual"):
    """Call with an endpoint row lock. No secrets or input documents in jobs."""
    if ep.runs.filter(state__in=ACTIVE).exists():
        raise Canceled("A call is already in progress.")
    if not (ep.credential or ep.pending):
        raise Canceled("Save a token first.")
    if ep.recover_at and ep.recover_at > now():
        raise Canceled("Calls paused after three failures. Wait for the recovery check.")
    args = {}
    if kind in CHECKS:
        if ep.runs.filter(kind__in=CHECKS, created_at__gt=now() - timedelta(minutes=1)).exists():
            raise Canceled("Only one check or sample per minute. Please wait.")
    else:
        if not (ep.enabled and ready(ep)):
            raise Canceled("Pass a sample and enable private previews first.")
        cid = record["cve_id"]
        today = now().replace(hour=0, minute=0, second=0, microsecond=0)
        prior = ep.runs.exclude(origin="shared").filter(kind=Kind.PREVIEW, cve_id=cid)
        if not budget(ep) and not prior.filter(created_at__gte=today).exists():
            raise Canceled("Daily unique CVE limit reached.")
        proof = contract.digest(record)
        if not regenerate and prior.filter(revision=ep.revision, evidence_hash=proof, state=State.OK).exists():
            raise Canceled("A draft for this evidence already exists. Open Activity.")
        if prior.filter(created_at__gte=today).count() >= 3:
            raise Canceled("Daily preview attempt limit reached for this CVE.")
        args = dict(cve_id=cid, project=project, evidence_hash=proof, material_hash=reuse_key(project, record),
                    policy_revision=project.selection_policy.revision)
    return ep.runs.create(kind=kind, actor=actor, origin=origin, revision=ep.revision, prompt_version=ep.prompt_version,
                          signature=transport.signature(ep), **args)


@transaction.atomic
def claim():
    # A worker crash may have left an uncertain call. Never replay it automatically.
    AIRun.objects.filter(state__in=ACTIVE, updated_at__lt=now() - timedelta(minutes=5)).update(
        state=State.HELD, note="Worker interrupted or unavailable. Check before retrying.", finished_at=now())
    run = AIRun.objects.select_for_update(skip_locked=True).filter(state=State.QUEUED).order_by("created_at").first()
    if not run:
        ep = AIEndpoint.objects.select_for_update(skip_locked=True).filter(recover_at__lte=now()).first()
        if not ep:
            return
        ep.recover_at = None
        ep.save()
        previous = ep.runs.filter(kind__in=CHECKS).order_by("-created_at").first()
        if not previous or previous.revision != ep.revision or not manager(previous.actor, ep.organization):
            return
        try:
            run = enqueue(ep, previous.actor, Kind.RECOVERY)
        except (Canceled, transport.Failure):
            return
    run.state = State.RUNNING
    run.save()
    return run


def guard(run):
    fresh = AIRun.objects.select_related("endpoint__organization", "actor").get(pk=run.pk)
    ep = fresh.endpoint
    if (fresh.state != State.RUNNING or run.revision != ep.revision
            or run.signature != transport.signature(ep) or not manager(fresh.actor, ep.organization)):
        raise Canceled("Settings or permissions changed.")
    if run.kind == Kind.STABLE:
        from .stable_jobs import verify
        return verify(fresh)
    if run.kind == Kind.PREVIEW:
        if not ep.enabled or not ready(ep):
            raise Canceled("Previews paused.")
        since = None
        if fresh.origin == "automatic":
            from .automatic import verify_match
            since = verify_match(fresh)
        _, data = public_record(fresh.actor, ep, fresh.project_id, run.cve_id, run.policy_revision, since=since)
        if contract.digest(data) != run.evidence_hash:
            raise Canceled("Public evidence changed. Review it again.")
        return data
    return contract.SAMPLE if run.kind == Kind.SAMPLE else None


@transaction.atomic
def finish(run, state, note, ms, result):
    ep = AIEndpoint.objects.select_for_update().get(pk=run.endpoint_id)
    current = AIRun.objects.select_for_update().get(pk=run.pk)
    if current.state != State.RUNNING:
        return
    if ep.revision != run.revision or transport.signature(ep) != run.signature:
        state, note = State.CANCELED, "Settings changed."
    if state == State.OK:
        ep.failures = 0
        ep.recover_at = None
        if run.kind == Kind.SAMPLE:
            if ep.pending:
                ep.credential, ep.pending = ep.pending, ""
                ep.rotated_at = now()
            ep.verified = run.signature
    elif state in (State.FAILED, State.HELD) and not (state == State.HELD and run.kind == Kind.STABLE):
        ep.failures += 1
        if run.origin != "automatic" or state == State.FAILED or ep.failures >= 3:
            from .automatic import stop_all
            stop_all(ep)
            ep.enabled = False
            ep.verified = ""
        if ep.failures >= 3 and run.kind != Kind.RECOVERY:
            ep.recover_at = now() + timedelta(minutes=5)
    ep.save()
    if state in (State.HELD, State.FAILED) and len(current.steps) < len(transport.STAGES):
        current.steps.append("Failed · " + note)
    current.elapsed_ms = ms
    current.finished_at = now()
    current.note = note
    current.state = state
    current.draft = result if state == State.OK else {}
    current.save()
    if run.kind == Kind.STABLE and state == State.HELD:
        # A withheld alert is not an outage. Existing drafts and reviews keep working.
        from .profile import strike
        strike(ep)


def process(heartbeat=None):
    run = claim()
    if not run:
        return False
    start = time.monotonic()
    steps = []
    result = {}

    def progress(index, label):
        if heartbeat:
            heartbeat()
        steps[:] = (steps + [""] * index)[:index] + [label]
        AIRun.objects.filter(pk=run.pk, state=State.RUNNING).update(steps=steps, updated_at=now())

    progress.calls = []
    try:
        record = guard(run)
        ep = run.endpoint
        if run.kind == Kind.STABLE:
            reply = transport.ask(ep, stable.PROMPT, stable.request(record), progress, lambda: guard(run))
            guard(run)
            result = stable.accept(reply, record)
            progress(4, "Every claim matches the evidence")
        else:
            prompt = ep.prompts.get(version=run.prompt_version).text
            result = transport.execute(ep, prompt, record, progress, lambda: guard(run))
            guard(run)
        if run.kind != Kind.STABLE and run.origin == "automatic" and "analysis_fa" not in result:
            raise contract.InvalidOutput("Missing Persian technical analysis.")
        state = State.OK
        note = "Model listed. Generation untested."
        if record:
            note = {Kind.SAMPLE: "Synthetic sample passed.", Kind.STABLE: "Every claim matches the evidence."}.get(
                run.kind, "Draft awaiting human review.")
    except Canceled as error:
        state, note = State.CANCELED, str(error)
    except (contract.InvalidOutput, stable.Hold) as error:
        state, note = State.HELD, str(error)
    except transport.Failure as error:
        state, note = State.FAILED, str(error)
    except Exception:
        # Never log a provider response, credentials, or request body.
        state, note = State.FAILED, "Worker error. Check configuration and retry."
    if progress.calls:
        AIRun.objects.filter(pk=run.pk).update(usage={"model": run.endpoint.model, "calls": progress.calls})
    finish(run, state, note, int((time.monotonic() - start) * 1000), result)
    return True

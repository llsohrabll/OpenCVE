"""Publication of Stable Persian v1: reviews, the frozen comparison and activation.

The digest covers the rules, wording, layouts, examples and approved outputs. Changing
any of them needs new reviews. Nothing here sends a notification.
"""
import copy
import json
import time
import unicodedata
from datetime import timedelta
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils.dateparse import parse_datetime
from django.utils.timezone import now

from authorization.policies import get_active_membership
from authorization.querysets import accessible_projects
from . import contract, jobs, stable, stable_fa, transport
from .jobs import Canceled
from .models import AIEndpoint, AIRun, StableCheck, StableReview

NAME = "Stable Persian v1"
REVIEWERS = 2
ROUNDS = 3
STOP_AFTER = 3  # Differences for one model. More calls cannot change a failed comparison.
STRIKES = 3     # Consecutive contract violations before unattended alerts stop.
HERE = Path(__file__).parent
CASES, OUTPUTS = (HERE / "fixtures" / n for n in ("stable_cases.json", "stable_outputs.json"))
PARTS = {"claim rules": HERE / "stable.py", "Persian wording": HERE / "stable_fa.py", "examples": CASES, "approved outputs": OUTPUTS,
         "email layout": Path(settings.BASE_DIR) / "templates" / "operations" / "stable_email.html"}


def normal(text):
    """Only line endings and Unicode composition are ignored. Half-spaces and punctuation count."""
    return unicodedata.normalize("NFC", text.replace("\r\n", "\n"))


@lru_cache(maxsize=1)
def parts():
    return {name: sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for name, path in PARTS.items()}


def current():
    return contract.digest([stable.SCHEMA, parts()])


@lru_cache(maxsize=1)
def examples():
    return json.loads(CASES.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def outputs():
    return json.loads(OUTPUTS.read_text(encoding="utf-8"))


def render_case(case, assessment):
    """Every channel's visible result for one example, or the reason it is withheld."""
    found = {}
    for channel in stable_fa.CHANNELS:
        try:
            payload, _ = stable_fa.render(case["facts"], assessment, channel, examples()["base"], case["escalated"])
        except stable.Hold as hold:
            found[channel] = {"hold": hold.code}
            continue
        found[channel] = {k: normal(v) for k, v in payload.items() if k != "html"}
        if "html" in payload:
            found[channel]["html_sha256"] = sha256(normal(payload["html"]).encode()).hexdigest()
    return found


def build_outputs():
    result = {}
    for case in examples()["cases"]:
        try:
            result[case["id"]] = render_case(case, stable.canonical(case["facts"]))
        except stable.Hold as hold:
            result[case["id"]] = {channel: {"hold": hold.code} for channel in stable_fa.CHANNELS}
    result["correction"] = stable_fa.correction(**examples()["correction"])
    return result


@lru_cache(maxsize=1)
def drift():
    """Examples that no longer render as approved. Any entry blocks unattended alerts."""
    made, approved = build_outputs(), outputs()
    return sorted(k for k in {*made, *approved} if made.get(k) != approved.get(k))


# Reviews

def may_review(user, org):
    """Organization administrators and people who already manage a project's notifications."""
    from dashboards.notify.jobs import manage, manager
    return manager(user, org) or bool(user and get_active_membership(user, org)) and any(
        manage(user, p) for p in accessible_projects(user, org).filter(active=True))


def verdicts(org):
    rows = StableReview.objects.filter(organization=org, profile=current()).select_related("reviewer").order_by("updated_at")
    return [r for r in rows if may_review(r.reviewer, org)]


def reviewed(org):
    rows = verdicts(org)
    return sum(r.approved for r in rows) >= REVIEWERS and all(r.approved for r in rows)


def review(org, user, approved, note, seen):
    """A verdict belongs to the exact text the reviewer had open."""
    if not may_review(user, org):
        raise Canceled("Only an administrator or a project notification manager can review the wording.")
    if seen != current():
        raise Canceled("The wording changed. Reopen the page and read the current version.")
    note = note.strip()
    if len(note) > 240 or not approved and not note:
        raise Canceled("Enter a reason up to 240 characters.")
    StableReview.objects.update_or_create(organization=org, profile=current(), reviewer=user,
                                          defaults=dict(approved=approved, note=note, updated_at=now()))
    if not approved:
        ep = AIEndpoint.objects.select_for_update().filter(organization=org).first()
        if ep and ep.stable.get("profile") == current():
            deactivate(ep, "A reviewer rejected the wording.")


# Comparison

def plan(check):
    return [(target["role"], number, case) for target in check.targets
            for number in range(1, check.rounds+1) for case in examples()["cases"]]


def calls(roles=1):
    return roles * ROUNDS * sum(case["model"] != "none" for case in examples()["cases"])


def target(ep, role):
    return dict(role=role, model=ep.model, response_model=ep.response_model, configuration=transport.configuration(ep))


def candidate(ep, model, response_model=""):
    """Same approved address, token and trust. Only the model ID differs. Never saved."""
    for value in filter(None, (model, response_model)):
        if not transport.MODEL.fullmatch(value):
            raise Canceled("Use an exact model ID without spaces.")
    other = copy.copy(ep)
    other.model, other.response_model = model, response_model
    if transport.configuration(other) == transport.configuration(ep):
        raise Canceled("Enter a model ID that differs from the current one.")
    return other


def start(ep, user, model="", response_model=""):
    if drift():
        raise Canceled("The current layouts do not match the approved outputs. Update Nightwatch before testing a model.")
    if not ep.enabled or not jobs.ready(ep):
        raise Canceled("Pass a sample and enable private previews first.")
    if ep.stable_checks.filter(state__in=("queued", "running")).exists():
        raise Canceled("A model check is already running.")
    targets = [target(ep, "current")]
    if model:
        targets.append(target(candidate(ep, model, response_model), "candidate"))
    return ep.stable_checks.create(actor=user, revision=ep.revision, profile=current(), targets=targets, rounds=ROUNDS)


def judge(case, raw):
    """Compare the decision first, then every visible channel."""
    try:
        assessment = stable.accept(raw, case["facts"])
    except stable.Flagged as error:
        good = case["model"] == "flag"
        return good, "Review requested" + (" as expected." if good else ". A valid result was expected. " + str(error))
    except stable.Hold as error:
        good = error.code == case["hold"]
        return good, "Held locally" + (" as expected." if good else ": " + str(error))
    except contract.InvalidOutput as error:
        return False, str(error)
    if case["model"] == "flag":
        return False, "Accepted a case that needs human review."
    found, approved = render_case(case, assessment), outputs()[case["id"]]
    wrong = [stable_fa.CHANNELS[k] for k in stable_fa.CHANNELS if found[k] != approved[k]]
    return not wrong, "Different text for " + ", ".join(wrong) if wrong else "Same decision and same text in every channel."


def usable(check):
    ep = check.endpoint
    if (check.profile != current() or check.revision != ep.revision or not ep.enabled or not jobs.ready(ep)
            or not jobs.manager(check.actor, ep.organization)
            or check.targets[0]["configuration"] != transport.configuration(ep)):
        raise Canceled("The connection, permissions or profile changed.")


def close(check, state, note):
    check.state, check.note, check.finished_at = state, note[:180], now()
    check.save()


@transaction.atomic
def reserve():
    """Record the next example before its call. An interrupted call is never sent twice."""
    check = StableCheck.objects.select_for_update(skip_locked=True).filter(
        state__in=("queued", "running")).order_by("created_at").first()
    if not check:
        return None
    ep = check.endpoint
    try:
        usable(check)
    except (Canceled, transport.Failure) as error:
        close(check, "canceled", str(error))
        return None
    if ep.recover_at and ep.recover_at > now() or ep.runs.filter(state__in=jobs.ACTIVE).exists():
        return None
    steps = plan(check)
    if check.results and check.results[-1]["ok"] is None:
        check.results[-1].update(ok=False, note="The worker stopped during this call.")
    while len(check.results) < len(steps):
        role, number, case = steps[len(check.results)]
        entry = dict(role=role, round=number, case=case["id"], ok=None, note="", ms=None)
        check.results.append(entry)
        if case["model"] != "none":
            check.state = "running"
            check.save()
            return check, case, role
        entry.update(zip(("ok", "note"), judge(case, "")))
    settle(check)
    return None


def settle(check):
    failures = {t["role"]: sum(r["role"] == t["role"] and r["ok"] is False for r in check.results) for t in check.targets}
    if max(failures.values()) >= STOP_AFTER:
        close(check, "failed", f"Stopped after {STOP_AFTER} differences. This result cannot pass.")
    elif len(check.results) == len(plan(check)):
        bad = sum(failures.values())
        close(check, "failed" if bad else "passed", f"{bad} of {len(check.results)} results differ." if bad else
              f"All {len(check.results)} results and {4*len(check.results)} channel comparisons match.")
    else:
        check.save()


def step(heartbeat=None):
    """Make at most one model call, and only when no other AI work is waiting."""
    claimed = reserve()
    if not claimed:
        return False
    check, case, role = claimed
    chosen = next(t for t in check.targets if t["role"] == role)
    ep = copy.copy(check.endpoint)
    ep.model, ep.response_model = chosen["model"], chosen["response_model"]

    def progress(index, label):
        if heartbeat:
            heartbeat()

    def guard():
        fresh = StableCheck.objects.select_related("endpoint__organization", "actor").get(pk=check.pk)
        if fresh.state != "running":
            raise Canceled("Model check canceled.")
        usable(fresh)

    began = time.monotonic()
    try:
        good, note = judge(case, transport.ask(ep, stable.PROMPT, stable.request(case["facts"]), progress, guard))
    except (Canceled, transport.Failure) as error:
        good, note = False, str(error)
    except Exception:
        good, note = False, "Worker error. Check the configuration and retry."
    with transaction.atomic():
        fresh = StableCheck.objects.select_for_update().get(pk=check.pk)
        if fresh.state == "running" and len(fresh.results) == len(check.results):
            fresh.results[-1].update(ok=good, note=note[:180], ms=round(1000*(time.monotonic()-began)))
            settle(fresh)
    return True


def scorecard(check):
    """Progress and every difference, one column per model."""
    total = len(plan(check)) // len(check.targets)
    columns = []
    for chosen in check.targets:
        rows = [r for r in check.results if r["role"] == chosen["role"]]
        columns.append(dict(chosen, done=sum(r["ok"] is not None for r in rows), total=total, good=sum(r["ok"] is True for r in rows),
                            wrong=[r for r in rows if r["ok"] is False]))
    return columns


# Activation

def qualified(ep):
    """The newest usable comparison for this exact configuration and profile."""
    since = parse_datetime(ep.stable.get("suspended_at") or "")
    wanted = transport.configuration(ep)
    for check in ep.stable_checks.filter(state="passed", profile=current(), rejected=False).order_by("-finished_at")[:20]:
        if (not since or check.finished_at > since) and any(t["configuration"] == wanted for t in check.targets):
            return check
    return None


def activate(ep, user):
    if drift():
        raise Canceled("The current layouts do not match the approved outputs.")
    if not ep.enabled or not jobs.ready(ep):
        raise Canceled("Pass a sample and enable private previews first.")
    if not reviewed(ep.organization):
        raise Canceled("Two different reviewers must approve the current wording first.")
    check = qualified(ep)
    if not check:
        raise Canceled("Run the model check for this connection first. Every result must match.")
    ep.stable = dict(profile=current(), check=str(check.pk), stamp=ep.verified, by=str(user.pk), at=now().isoformat())
    ep.save(update_fields=["stable", "updated_at"])


def deactivate(ep, note, *, suspended=False):
    """Stop new assessments and pending alerts. Accepted messages and history stay unchanged."""
    last = ep.stable.get("suspended_at", "")
    ep.stable = dict(note=note, suspended_at=now().isoformat() if suspended else last)
    ep.save(update_fields=["stable", "updated_at"])


def active(ep):
    """The notification worker has no model key, so it compares the stamp the AI worker verified."""
    return bool(ep and ep.verified and ep.stable.get("stamp") == ep.verified and ep.stable.get("profile") == current()
                and not drift())


def switch(ep, user, check):
    """Adopt a passed candidate. The new connection still needs its own sample and confirmation."""
    chosen = next((t for t in check.targets if t["role"] == "candidate"), None)
    if check.state != "passed" or check.rejected or check.profile != current() or not chosen:
        raise Canceled("Only a candidate that matched every example can replace the current model.")
    other = candidate(ep, chosen["model"], chosen["response_model"])
    if transport.configuration(other) != chosen["configuration"]:
        raise Canceled("The connection changed after this comparison. Run it again.")
    ep.model, ep.response_model = other.model, other.response_model
    deactivate(ep, "Model changed. Confirm the connection, project and rules again.")
    jobs.invalidate(ep)


def sheet():
    """Every example with its approved text, for the people who review the wording."""
    groups = {}
    for case in examples()["cases"]:
        approved = outputs()[case["id"]]
        messages = [dict(provider=k, hold=stable.HOLDS[v["hold"]]) if "hold" in v else dict(provider=k, content=v)
                    for k, v in approved.items()]
        try:
            claims = list(stable.expected(case["facts"]))
        except stable.Hold:
            claims = []
        groups.setdefault(case["group"], []).append(dict(case, messages=messages, claims=claims,
            title=case["id"].replace("-", " ").capitalize(), held=all("hold" in m for m in messages),
            answer={"pass": "The model must return exactly these claims.", "flag": "The model must ask for human review.",
                    "none": "Withheld before any model call."}[case["model"]]))
    return list(groups.items())


def health(ep):
    """Withheld results are reported apart from delivery failures."""
    rows = list(ep.runs.filter(kind=AIRun.Kind.STABLE, created_at__gte=now()-timedelta(days=30)).values_list("state", flat=True))
    return dict(total=len(rows), passed=rows.count("ok"), held=rows.count("held"), failed=rows.count("failed"))


def strike(ep):
    """Pause after repeated contract violations. A request for human review is a valid answer."""
    recent = list(ep.runs.filter(kind=AIRun.Kind.STABLE, revision=ep.revision, state__in=("ok", "held")).order_by(
        "-finished_at").values_list("state", "note")[:STRIKES])
    if len(recent) == STRIKES and all(state == "held" and not note.startswith(stable.FLAG) for state, note in recent):
        deactivate(ep, f"Paused after {STRIKES} replies in a row that did not match the evidence.", suspended=True)

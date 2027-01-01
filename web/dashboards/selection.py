"""Local event selection shared by historical previews and future summary consumers."""
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from decimal import Decimal
from functools import lru_cache
from hashlib import sha256

from django.db.models import Q
from django.utils.dateparse import parse_date
from django.utils.timezone import now

from changes.models import Change
from cves.constants import PRODUCT_SEPARATOR
from cves.models import Cve
from dashboards.insights import VERSIONS, rating, with_day
from dashboards.models import SelectionPolicy
from projects.services.subscriptions import project_subscription_vendor_keys

Mode = SelectionPolicy.Mode
WINDOWS = {"24h": "24 hours", "7d": "7 days", "30d": "30 days"}
EVENTS = {
    "published": "New publication",
    "first": "First subscription match",
    "kev": "Added to CISA KEV",
    "score": "CVSS threshold crossed",
    "affected": "Affected products or versions changed",
    "fix": "New patch or remediation reference",
    "withdrawn": "Withdrawn or rejected",
}
KEV = {"any": "Any KEV status", "yes": "In CISA KEV", "no": "Outside CISA KEV"}
DEFAULTS = dict(events=list(EVENTS), scope=[], cvss=None, epss=None, kev="any", unscored=True)
# Match explicit patch indicators only. A generic new link does not establish a fix.
PATCH = re.compile(r"(?:^|[/._-])(?:patch(?:es)?|hotfix|remediation|security-update)(?:[/._?#-]|$)", re.I)
REJECTED = re.compile(r"^[\s*]*(?:reject(?:ed)?|withdrawn)\b", re.I)


def label(key):
    return key.replace(PRODUCT_SEPARATOR, " / ")


def rules_for(project):
    policy = getattr(project, "selection_policy", None)
    if not policy or policy.mode == Mode.ALL:
        return DEFAULTS
    return {**DEFAULTS, **policy.rules}


def describe(rules):
    scope = rules["scope"]
    parts = [f"{len(scope)} chosen subscriptions" if scope else "All current subscriptions"]
    if rules["cvss"] is not None:
        parts.append(f'CVSS ≥ {rules["cvss"]}' + (" or unscored" if rules["unscored"] else ""))
    elif not rules["unscored"]:
        parts.append("Scored only")
    if rules["epss"] is not None:
        parts.append(f'EPSS ≥ {rules["epss"]}%')
    if rules["kev"] != "any":
        parts.append(KEV[rules["kev"]])
    parts.append("All tracked events" if set(rules["events"]) == set(EVENTS)
                 else " or ".join(EVENTS[e] for e in rules["events"]))
    return " · ".join(parts)


def mapping(value):
    return value if isinstance(value, dict) else {}


def strings(values):
    return {item for item in values if isinstance(item, str) and item} if isinstance(values, list) else set()


def number(value, maximum):
    if not re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]+)?", str(value)):
        return None
    n = Decimal(str(value))
    return n if n <= maximum else None


def kev_since(raw):
    try:
        day = parse_date(str(raw)[:10])
    except ValueError:
        return None
    return datetime.combine(day, time.min, timezone.utc) if day else None


@dataclass
class Candidate:
    cve: Cve
    score: str
    version: str
    epss: Decimal | None
    kev: bool
    matches: list = field(default_factory=list)
    latest: datetime | None = None
    key: str = ""

    def reject(self, rule):
        if not self.score and not rule["unscored"]:
            return "Missing CVSS"
        if self.score and rule["cvss"] is not None and Decimal(self.score) < Decimal(rule["cvss"]):
            return "Below minimum CVSS"
        if rule["epss"] is not None:
            if self.epss is None:
                return "Missing EPSS"
            if self.epss < Decimal(rule["epss"]):
                return "Below minimum EPSS"
        if rule["kev"] != "any" and self.kev != (rule["kev"] == "yes"):
            return "KEV status"
        return ""


@dataclass
class Result:
    rows: list = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)
    counts: Counter = field(default_factory=Counter)
    incomplete: int = 0

    @property
    def matched(self):
        return self.counts.total()

    @property
    def skipped_count(self):
        return self.skipped.total()

    @property
    def skip_reasons(self):
        # Django template lookups on a Counter return zero for "items" and "total".
        return self.skipped.most_common()

    @property
    def before(self):
        return self.matched + self.skipped_count

    @property
    def overlaps(self):
        return self.matched - len(self.rows)


def candidate(cve, end):
    """Read the scores that a policy can filter on, plus the KEV date for its own event."""
    metrics = mapping(cve.metrics)

    def data(name):
        return mapping(mapping(metrics.get(name)).get("data"))

    _, score, version = rating(*(data(k).get("score") for k, _ in VERSIONS))
    epss = number(data("epss").get("score"), 1)
    added = kev_since(data("kev").get("dateAdded"))
    return Candidate(cve, score, version, None if epss is None else epss * 100, bool(added and added < end)), added


def eligible(project, cve, end):
    """Apply the current policy to a publisher event that leaves the CVE record unchanged.

    Returns the matching subscription keys and, when the policy excludes the CVE, the reason.
    """
    policy = getattr(project, "selection_policy", None)
    if (not project.active or not policy or policy.mode not in (Mode.ALL, Mode.SELECTED) or not policy.enabled_since):
        return set(), "Policy is off"
    rule = rules_for(project)
    keys = strings(cve.vendors).intersection(project_subscription_vendor_keys(project))
    if rule["scope"]:
        keys.intersection_update(rule["scope"])
    if not keys:
        return keys, "Outside chosen subscriptions"
    if "fix" not in rule["events"]:
        return keys, "Remediation events are off"
    return keys, candidate(cve, end)[0].reject(rule)


def change_signals(cve, changes):
    """Read each local KB file at most once per scan. Never dereference advisory links."""
    try:
        history = mapping(mapping(cve.kb_json).get("opencve")).get("changes", [])
    except (OSError, ValueError, RecursionError):
        history = []
    by_id = {entry.get("id"): entry.get("data") for entry in history
             if isinstance(entry, dict) and isinstance(entry.get("id"), str)} if isinstance(history, list) else {}
    for when, uid in changes:
        details = by_id.get(str(uid))
        if not isinstance(details, list):
            yield when, "missing", None
            continue
        for item in details:
            kind = mapping(item).get("type")
            raw = mapping(item).get("details")
            data = mapping(raw)
            if kind == "first_time":
                yield when, "first", strings(raw)
            elif kind in ("cpes", "vendors"):
                if strings(data.get("added")) ^ strings(data.get("removed")):
                    yield when, "affected", None
            elif kind == "metrics":
                added = mapping(data.get("added"))
                if added.get("kev"):
                    yield when, "kev", None
                for name, _ in VERSIONS:
                    delta = mapping(mapping(data.get("updated")).get(name))
                    old = number(mapping(delta.get("old")).get("score"), 10)
                    new = number(mapping(delta.get("new", added.get(name))).get("score"), 10)
                    if new is not None and (name in added or old is not None):
                        yield when, "score", (old, new)
            elif kind == "references":
                for ref in strings(data.get("added")) - strings(data.get("removed")):
                    if PATCH.search(ref.split("?", 1)[0].split("#", 1)[0]):
                        yield when, "fix", None
                        break
            elif kind == "description":
                if REJECTED.match(str(data.get("new"))) and not REJECTED.match(str(data.get("old"))):
                    yield when, "withdrawn", None


class IncompleteHistory(Exception):
    """Retry uncached on the next request while a repository is catching up."""


@lru_cache(maxsize=16384)
def catalog_signals(cve_id, updated_at, revisions):
    """Cache only compact public evidence by immutable change IDs and catalog revision.

    A temporary model releases the full KB document immediately. Project names,
    authorizations, rules, result sets and scores are never cached.
    """
    signals = tuple(change_signals(Cve(cve_id=cve_id), revisions))
    if any(kind == "missing" for _, kind, _ in signals):
        raise IncompleteHistory(signals)
    return signals


def crosses(pair, minimum):
    old, new = pair
    levels = (Decimal(minimum),) if minimum is not None else (4, 7, 9)
    return any((old is None or old < level) and new >= level for level in levels)


def reasons(signals, keys, rule, since):
    events = {}
    for when, kind, value in signals:
        if when < since or kind not in rule["events"]:
            continue
        if kind == "first" and not keys.intersection(value):
            continue
        if kind == "score" and not crosses(value, rule["cvss"]):
            continue
        events[kind] = max(events.get(kind, when), when)
    return events


PREVIEW_LIMIT = 2500


class SelectionLimit(Exception):
    """The selected time window exceeds the caller's processing budget."""


def select(projects, start, end, *, preview=False, overrides=None, cve_id=None, limit=None):
    """One result per organization/CVE, with a reproducible key per material revision.

    Pass an already authorized, fresh project queryset. Only previews may simulate
    rules or include disabled policies. Recheck before any future external action.
    """
    if not start < end <= start + timedelta(days=30):
        raise ValueError("Choose a positive interval of up to 30 days.")
    if overrides and not preview:
        raise ValueError("Overrides are preview-only.")
    if preview and limit is None:
        limit = PREVIEW_LIMIT
    output = Result()
    scopes = defaultdict(set)
    configs = {}
    organization = None
    for p in projects:
        if organization is not None and p.organization_id != organization:
            raise ValueError("Select projects from a single organization.")
        organization = p.organization_id
        policy = getattr(p, "selection_policy", None)
        if not p.active:
            continue
        since = start
        if not preview:
            if not policy or policy.mode not in (Mode.ALL, Mode.SELECTED) or not policy.enabled_since:
                continue
            since = max(start, policy.enabled_since)
            if since >= end:
                continue
        rule = (overrides or {}).get(p.pk, rules_for(p))
        configs[p.pk] = (p, rule, since)
        for key in project_subscription_vendor_keys(p):
            scopes[key].add(p.pk)
    if not scopes:
        return output

    changes = Change.objects.filter(created_at__gte=start, created_at__lt=end)
    days = Q(added__gte=start.date().isoformat(), added__lte=end.date().isoformat())
    published = Q(created_at__gte=start, created_at__lt=end)
    base = Cve.objects.filter(vendors__has_any_keys=list(scopes), created_at__lt=end)
    if cve_id is not None:
        base = base.filter(cve_id=cve_id)
        changes = changes.filter(cve__cve_id=cve_id)
    history = defaultdict(list)
    scoped_changes = changes.filter(cve__vendors__has_any_keys=list(scopes)).values_list(
        "cve_id", "created_at", "id", "types"
    )
    if limit:
        scoped_changes = scoped_changes[:limit * 5 + 1]
    for index, (cid, when, uid, kinds) in enumerate(scoped_changes.iterator()):
        if limit and index >= limit * 5:
            raise SelectionLimit
        history[cid].append((when, uid, kinds))
    # Reuse the already scoped change IDs instead of repeating a large change join.
    # Run the two indexed time scans separately from the wide subscription search.
    recent = base.filter(published).values_list("pk", flat=True).union(
        with_day(base).filter(days, added__isnull=False).values_list("pk", flat=True)
    )
    ids = set(history).union(recent[:limit + 1] if limit else recent)
    if limit and len(ids) > limit:
        raise SelectionLimit
    processed = 0
    candidates = Cve.objects.filter(pk__in=ids, created_at__lt=end).only(
        "cve_id", "title", "description", "vendors", "metrics", "created_at", "updated_at"
    )
    for cve in candidates.iterator(chunk_size=250):
        row, added = candidate(cve, end)
        signals = []
        if cve.created_at >= start:
            signals.append((cve.created_at, "published", None))
        if added and start <= added < end:
            signals.append((added, "kev", None))
        relevant = [h for h in history[cve.pk] if strings(h[2]) & {
            "first_time", "cpes", "vendors", "metrics", "references", "description"
        }]
        if relevant:
            revisions = tuple(sorted((when, uid) for when, uid, _ in relevant))
            try:
                signals.extend(catalog_signals(cve.cve_id, cve.updated_at, revisions))
            except IncompleteHistory as exc:
                signals.extend(exc.args[0])
        incomplete = any(k == "missing" for _, k, _ in signals)
        output.incomplete += int(incomplete)
        if not history[cve.pk] and not signals:
            continue
        matched = defaultdict(set)
        for key in strings(cve.vendors):
            for pid in scopes.get(key, ()):
                matched[pid].add(key)
        processed += len(matched)
        if limit and processed > limit:
            raise SelectionLimit
        for pid, keys in matched.items():
            project, rule, since = configs[pid]
            if rule["scope"]:
                keys.intersection_update(rule["scope"])
            rejected = row.reject(rule) if keys else "Outside chosen subscriptions"
            events = reasons(signals, keys, rule, since)
            if rejected or not events:
                output.skipped[rejected or ("Missing change details" if incomplete else "No selected event")] += 1
                continue
            when = max(events.values())
            output.counts[pid] += 1
            row.matches.append(dict(project=project, keys=sorted(map(label, keys)),
                                    event_times=events, events=[name for k, name in EVENTS.items() if k in events]))
            row.latest = max(row.latest or when, when)
        if row.matches:
            row.matches.sort(key=lambda m: m["project"].name.casefold())
            row.key = sha256(f"{organization}/{cve.cve_id}/{row.latest.isoformat()}".encode()).hexdigest()
            output.rows.append(row)
    output.rows.sort(key=lambda r: (r.latest, r.cve.cve_id), reverse=True)
    return output


def preview(projects, period, overrides=None):
    end = now()
    return select(projects, end - timedelta(days={"24h": 1, "7d": 7, "30d": 30}[period]),
                  end, preview=True, overrides=overrides)

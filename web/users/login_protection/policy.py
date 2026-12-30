"""One-use server verification and shared, bounded password admission.

A successful challenge is consumed in its own durable transaction. No authorization
to check a password is kept in the browser or session. The caller must proceed
directly to reserve() in that submission and resolve the ticket after evaluation.
"""

import hashlib
import hmac
import json
import logging
import math
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import wraps
from ipaddress import ip_address

from allauth.account.internal.userkit import filter_users_by_email, get_user_by_username
from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.db import connection, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from .models import LoginChallenge, LoginWindow

log = logging.getLogger(__name__)
_SESSION_MARKER = "_nw_signin_scope"
_REVISION = "signin-v1"
_MINUTE = timedelta(minutes=1)
_CREDENTIAL_WINDOW = timedelta(minutes=15)
_LEASE = timedelta(seconds=90)
_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
# Per-source and system-wide rolling budgets. Independent of account limits.
_BUDGETS = {"issue": (60, 600), "submit": (120, 1200), "password": (60, 600)}


class Denied(Exception):
    def __init__(self, code="invalid", retry_after=0):
        self.code = code
        self.retry_after = retry_after
        self.status = {"limited": 429, "unavailable": 503}.get(code, 400)
        super().__init__(code)


@dataclass(frozen=True, repr=False)
class Issued:
    handle: str
    form_id: str
    media: object
    expires_at: datetime


@dataclass(frozen=True, repr=False)
class Ticket:
    key: str
    nonce: str
    user: AbstractBaseUser | None


def _guard(operation):
    @wraps(operation)
    def guarded(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except Denied:
            raise
        except Exception as exc:
            # Never include SQL, identifiers, answers, grants or exception content.
            log.error(
                "Sign-in protection %s failed (%s)", operation.__name__, type(exc).__name__
            )
            raise Denied("unavailable", 30) from None

    return guarded


def _now():
    # The database clock is shared by all workers. Refuse significant host drift.
    with connection.cursor() as cursor:
        cursor.execute("SELECT clock_timestamp()")
        now = cursor.fetchone()[0]
    if abs(now - timezone.now()) > timedelta(seconds=30):
        raise Denied("unavailable", 30)
    return now


def _mac(secret, *parts):
    message = json.dumps(parts, separators=(",", ":")).encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _key(*parts):
    # Independent of the verifier key so rotating it retains pressure history.
    return _mac(settings.SECRET_KEY, "nightwatch-login", *parts)


def _verifier_key():
    key = getattr(settings, "LOGIN_PROTECTION_KEY", "")
    if not isinstance(key, str) or len(key.strip()) < 32 or key == settings.SECRET_KEY:
        raise Denied("unavailable", 30)
    return key


@sensitive_variables()
def _verifier(record, answer):
    return _mac(
        _verifier_key(), _REVISION, getattr(settings, "LOGIN_PROTECTION_EPOCH", "1"),
        record.handle_hash, record.session_hash, record.form_id, record.purpose,
        record.mode, record.issued_at.isoformat(), record.expires_at.isoformat(), answer,
    )


def _binding(request, *, create=False):
    session = request.session
    saved = session.get(_SESSION_MARKER)  # load and validate the session first
    if not session.session_key:
        if not create:
            raise Denied()
        session.create()
    binding = _key("session", session.session_key)
    if create:
        if saved != binding:
            session[_SESSION_MARKER] = binding
    elif saved != binding:
        raise Denied()
    return binding


def _lock(key):
    window, _ = LoginWindow.objects.select_for_update().get_or_create(
        key=key,
        defaults={
            "observed_at": _now,
            "expires_at": lambda: _now() + timedelta(minutes=5),
        },
    )
    return window


def _check(window, now, period):
    # A damaged window must never silently become an empty attempt history.
    if (
        window.observed_at > now
        or window.expires_at < window.observed_at
        or not isinstance(window.events, list)
        or any(
            type(t) not in (int, float) or not 0 <= t <= window.observed_at.timestamp()
            for t in window.events
        )
        or window.events != sorted(window.events)
    ):
        raise Denied("unavailable", 30)
    if window.paused_until and now < window.paused_until:
        _wait(window.paused_until, now)
    cutoff = (now - period).timestamp()
    window.events = [t for t in window.events if t > cutoff]


def _wait(deadline, now):
    raise Denied("limited", max(1, math.ceil((deadline - now).total_seconds())))


def _save(window, now, period):
    window.observed_at = now
    window.expires_at = now + period
    window.save()


def _charge(key, limit):
    window = _lock(key)
    now = _now()
    _check(window, now, _MINUTE)
    if len(window.events) >= limit:
        raise Denied("limited", max(1, math.ceil(window.events[0] + 60 - now.timestamp())))
    window.events.append(now.timestamp())
    _save(window, now, _MINUTE)


def _budget(request, action):
    address = getattr(request, "nw_client_ip", None) or request.META.get("REMOTE_ADDR")
    source = str(ip_address(address)) if address else "unspecified"
    source_cap, aggregate_cap = _BUDGETS[action]
    with transaction.atomic():
        _charge(_key("source", action, source), source_cap)
        _charge(_key("aggregate", action), aggregate_cap)
    if secrets.randbelow(32) == 0:
        prune()


def _session_window(binding):
    gate = _lock(_key("check", binding))
    now = _now()
    _check(gate, now, timedelta(minutes=5))
    return gate, now


def _form_capacity(binding, form_id, now):
    active = LoginChallenge.objects.filter(session_hash=binding)
    active.filter(expires_at__lte=now).delete()
    if active.exclude(form_id=form_id).count() >= 3:
        _wait(active.order_by("expires_at").first().expires_at, now)


@_guard
@sensitive_variables()
def issue(request, purpose, render, *, form_id="", extended=False, mode="image"):
    _verifier_key()
    if purpose not in ("login", "reauthenticate") or mode not in ("image", "audio", "objects"):
        raise Denied()
    if form_id and not re.fullmatch(r"[a-zA-Z0-9_-]{22}", form_id):
        raise Denied()
    _budget(request, "issue")
    binding = _binding(request, create=True)
    form_id = form_id or secrets.token_urlsafe(16)
    with transaction.atomic():
        _, now = _session_window(binding)
        _form_capacity(binding, form_id, now)
        _charge(_key("forms", binding), 6)

    # Rendering runs outside the lock. A rendering fault cannot destroy a
    # previously valid form. Check capacity again before committing replacement.
    answer = f"{secrets.randbelow(1_000_000):06d}"
    media = render(answer)
    if not media:
        raise Denied("unavailable", 30)
    handle = secrets.token_urlsafe(32)
    with transaction.atomic():
        _, now = _session_window(binding)
        _form_capacity(binding, form_id, now)
        LoginChallenge.objects.filter(session_hash=binding, form_id=form_id).delete()
        record = LoginChallenge(
            session_hash=binding, form_id=form_id, purpose=purpose, mode=mode,
            handle_hash=_key("handle", handle), issued_at=now,
            expires_at=now + timedelta(seconds=1200 if extended else 120),
        )
        record.verifier = _verifier(record, answer)
        record.save(force_insert=True)
    return Issued(handle, form_id, media, record.expires_at)


@_guard
@sensitive_variables()
def consume(request, purpose, form_id, handle, answer, mode="image"):
    _verifier_key()
    _budget(request, "submit")
    binding = _binding(request)
    error = None
    with transaction.atomic(durable=True):
        gate, now = _session_window(binding)
        record = None
        if (
            re.fullmatch(r"[a-zA-Z0-9_-]{22}", form_id or "")
            and re.fullmatch(r"[a-zA-Z0-9_-]{43}", handle or "")
        ):
            record = LoginChallenge.objects.select_for_update().filter(
                handle_hash=_key("handle", handle), session_hash=binding,
                form_id=form_id, purpose=purpose,
            ).first()
        if record is None:
            error = Denied()
        else:
            now = _now()
            if now < record.issued_at:
                error = Denied("unavailable", 30)
            elif now >= record.expires_at:
                error = Denied("expired")
            elif mode != record.mode:
                error = Denied()
            else:
                value = (answer or "").translate(_DIGITS)
                if not re.fullmatch("[0-9]{6}", value) or not hmac.compare_digest(
                    record.verifier, _verifier(record, value)
                ):
                    error = Denied()
            record.delete()
        if error and error.code == "invalid":
            gate.events.append(now.timestamp())
            if len(gate.events) >= 5:
                gate.paused_until = now + _MINUTE
            _save(gate, now, timedelta(minutes=5))
    # A rejected eligible submission is consumed too. Never roll it back by
    # raising the public error inside the durable block.
    if error:
        raise error


def _identity(identifier, user):
    """Match the pinned allauth login rules. Reuse this result during admission."""
    if user is None:
        identity = identifier.strip()
        if not identity or len(identity) > 320:
            raise Denied()
        username_match = get_user_by_username(identity)
        matches = [username_match] if username_match is not None else []
        if "@" in identity:
            matches.extend(
                filter_users_by_email(identity, prefer_verified=True, for_login=True)
            )
        # Never charge an arbitrary account for an ambiguous identifier.
        if len({match.pk for match in matches}) > 1:
            raise Denied()
        if not matches:
            return _key("unknown", identity.casefold()), None
        user = matches[0]
    return _key("account", str(user.pk)), user


def _finish(window, now, failed):
    window.reserved_until = None
    window.reservation_hash = ""
    if failed:
        window.events.append(now.timestamp())
        if len(window.events) >= 5:
            seconds = min(900, 60 * 2 ** (len(window.events) - 5))
            window.paused_until = now + timedelta(seconds=seconds)
    _save(window, now, _CREDENTIAL_WINDOW)


def _account_window(key):
    window = _lock(key)
    now = _now()
    if bool(window.reserved_until) != bool(window.reservation_hash):
        raise Denied("unavailable", 30)
    if window.reserved_until and window.reserved_until <= now:
        # A lost worker spends one slot at lease expiry, never a new slot
        # on every retry. Stale completions cannot finalize a newer reservation.
        _check(window, window.reserved_until, _CREDENTIAL_WINDOW)
        _finish(window, window.reserved_until, True)
    _check(window, now, _CREDENTIAL_WINDOW)
    return window, now


@_guard
def reserve(request, identifier, *, user=None):
    """Account and network limits for both browser and machine password use."""
    _budget(request, "password")
    key, principal = _identity(identifier, user)
    ticket = Ticket(key, secrets.token_urlsafe(24), principal)
    with transaction.atomic(durable=True):
        window, now = _account_window(key)
        if window.reserved_until:
            raise Denied("limited", 1)
        if len(window.events) >= 10:
            raise Denied("limited", max(1, math.ceil(window.events[0] + 900 - now.timestamp())))
        window.reservation_hash = _key("reservation", ticket.nonce)
        window.reserved_until = now + _LEASE
        _save(window, now, _CREDENTIAL_WINDOW + _LEASE)
    return ticket


@_guard
def _resolve(ticket, failed):
    with transaction.atomic(durable=True):
        window, now = _account_window(ticket.key)
        if not hmac.compare_digest(
            window.reservation_hash, _key("reservation", ticket.nonce)
        ):
            raise Denied("unavailable", 30)
        _finish(window, now, failed)


def failure(ticket):
    _resolve(ticket, failed=True)


def release(ticket):
    """Resolve a correct password, retaining prior failures until MFA finishes."""
    _resolve(ticket, failed=False)


@_guard
def revoke(request):
    binding = request.session.pop(_SESSION_MARKER, None)
    if binding:
        with transaction.atomic():
            _lock(_key("check", binding))
            LoginChallenge.objects.filter(session_hash=binding).delete()


@_guard
def complete(user, request=None):
    """Call only for the eligible completed sign-in, never a pending MFA step."""
    if request is not None:
        revoke(request)
    with transaction.atomic():
        window = _lock(_key("account", str(user.pk)))
        now = _now()
        if window.reserved_until and window.reserved_until <= now:
            window.reserved_until = None
            window.reservation_hash = ""
        window.events = []
        window.paused_until = None
        _save(window, now, _CREDENTIAL_WINDOW + _LEASE)


@_guard
def prune():
    """Bound deletion work even after a long outage. No dependency on Airflow."""
    with transaction.atomic():
        now = _now()
        for model in (LoginChallenge, LoginWindow):
            stale = (
                model.objects.select_for_update(skip_locked=True)
                .filter(expires_at__lte=now)
                .order_by("expires_at")
                .values_list("pk", flat=True)[:256]
            )
            model.objects.filter(pk__in=list(stale)).delete()


def readiness():
    """Private service health only. Never issue, solve or charge a challenge."""
    result = {
        "ready": False, "configured": False, "clock": False, "store": False,
        "challenges": 0, "stale": 0, "pending": 0, "abandoned": 0,
    }
    try:
        _verifier_key()
        result["configured"] = True
        now = _now()
        result["clock"] = True
        result["challenges"] = LoginChallenge.objects.filter(expires_at__gt=now).count()
        result["stale"] = LoginChallenge.objects.filter(expires_at__lte=now).count()
        inconsistent = LoginWindow.objects.filter(
            reserved_until__isnull=False, reservation_hash=""
        ).exists() or LoginWindow.objects.filter(
            reserved_until__isnull=True
        ).exclude(reservation_hash="").exists()
        if inconsistent:
            raise Denied("unavailable", 30)
        result["pending"] = LoginWindow.objects.filter(reserved_until__gt=now).count()
        result["abandoned"] = LoginWindow.objects.filter(reserved_until__lte=now).count()
        prune()
        result["store"] = True
        result["ready"] = True
    except Exception as exc:
        log.error("Sign-in readiness failed (%s)", type(exc).__name__)
    return result

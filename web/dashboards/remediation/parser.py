"""Strict local replay format. This adapter does not support publisher transports."""
import hashlib
import json
import re
from datetime import datetime

MAX_BYTES = 64 * 1024
MAX_PAGES = 20
MAX_RECORDS = 100
SOURCE = "Northstar-fixture-v1"
SCOPE_FIELDS = ("product", "branch", "platform", "architecture", "package")
KEYS = {"issuer", "advisory", "revision", "subject", "published", "scope",
        "remediation", "evidence_key"}


class InvalidPage(ValueError):
    """Fixed diagnostic codes only. Never pass through provider text."""


def digest(record):
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _pairs(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InvalidPage("duplicate_field")
    return obj


def _text(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+ /-]{0,95}", value)


def _validate(record):
    if not isinstance(record, dict) or set(record) != KEYS:
        raise InvalidPage("unsupported_schema")
    if (record["issuer"] != "Northstar" or type(record["revision"]) is not int
            or not 1 <= record["revision"] <= 2147483647
            or not all(_text(record[k]) for k in ("advisory", "subject", "evidence_key"))
            or not record["advisory"].startswith("LAB-")
            or not record["subject"].startswith("LAB-")):
        raise InvalidPage("unapproved_subject")
    scope = record["scope"]
    if (not isinstance(scope, dict) or set(scope) != set(SCOPE_FIELDS)
            or not all(_text(v) for v in scope.values())):
        raise InvalidPage("unsupported_scope")
    remedy = record["remediation"]
    if not isinstance(remedy, dict):
        raise InvalidPage("unsupported_action")
    if remedy.get("type") == "vendor_fix":
        if (set(remedy) != {"type", "fixed_package", "requires_service_restart"}
                or type(remedy["requires_service_restart"]) is not bool
                or not _text(remedy["fixed_package"])):
            raise InvalidPage("unsupported_action")
    elif set(remedy) != {"type"} or remedy["type"] not in ("no_fix", "withdrawn"):
        raise InvalidPage("unsupported_action")
    date = record["published"]
    if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", date):
        raise InvalidPage("invalid_publisher_time")
    try:
        datetime.fromisoformat(date.replace("Z", "+00:00"))
    except ValueError:
        raise InvalidPage("invalid_publisher_time") from None


def parse(body, media_type):
    if media_type != "application/json":
        raise InvalidPage("unsupported_media")
    if not isinstance(body, bytes) or len(body) > MAX_BYTES:
        raise InvalidPage("body_limit")
    try:
        records = json.loads(body.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, RecursionError):
        raise InvalidPage("invalid_json") from None
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise InvalidPage("record_limit")
    for record in records:
        _validate(record)
    return records

"""Only structured public catalog fields cross the inference boundary."""
import hashlib
import json
import re
import unicodedata
from pathlib import Path

from dashboards.insights import VECTOR, dimensions
from dashboards.selection import REJECTED, VERSIONS, mapping, rating

DEFAULT_PROMPT = Path(__file__).with_name("prompt_fa.txt").read_text(encoding="utf-8").strip()
SAMPLE = {
    "cve_id": "CVE-2099-90001", "record_status": "synthetic",
    "published_at": "2099-01-02T00:00:00Z", "updated_at": "2099-01-03T00:00:00Z",
    "change": "Synthetic advisory update", "affected": ["Example Gateway"],
    "cvss": {"version": "3.1", "score": "7.5"}, "epss": None, "kev": None,
    "evidence": [{"id": "S1", "publisher": "Synthetic example", "date": "2099-01-03",
                  "excerpt": "Example Gateway from 4.2.0 before 4.2.3 can lose availability "
                             "when logging is enabled. Check the installed version and logging setting."}],
}
FIELDS = ("subject_fa", "summary_fa", "affected_fa", "impact_fa", "chat_fa")
KEYS = {*FIELDS, "cve_id", "actions_fa", "uncertainties_fa", "evidence_ids", "review_required"}
LINK = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]{1,20}://|www\.|[\w.-]+@|"
                  r"(?:[a-z0-9-]+\.)+[a-z]{2,}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b)\S*")
IDENTIFIER = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
NUMBER = re.compile(r"\d+(?:\.\d+)*")
PERSIAN = re.compile(r"[آ-غف-یپچژگک]{2,}")


class InvalidOutput(ValueError):
    pass


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(dump(value).encode()).hexdigest()


def public_text(value, size):
    value = LINK.sub("[redacted]", str(value or "")[:size * 2])
    return " ".join(value.split())[:size]


def evidence(cve):
    if not IDENTIFIER.fullmatch(cve.cve_id):
        raise ValueError("Invalid CVE ID.")
    metrics = mapping(cve.metrics)

    def data(key):
        return mapping(mapping(metrics.get(key)).get("data"))

    _, score, version = rating(*(data(key).get("score") for key, _ in VERSIONS))
    epss = data("epss")
    try:
        probability = float(epss["score"])
        pct = round(100 * probability, 5) if 0 <= probability <= 1 else None
    except (ValueError, KeyError, TypeError, OverflowError):
        pct = None
    kev = data("kev").get("dateAdded")
    affected = sorted({public_text(key.replace("$PRODUCT$", " / "), 128)
                       for key in cve.vendors if isinstance(key, str) and "$PRODUCT$" in key})[:24]
    title = public_text(cve.title, 400)
    excerpt = public_text(cve.description, 2500)
    # Share only the public attack-vector label from the score selected above.
    vector = next((data(key).get("vector") for key, v in VERSIONS if v == version), None)
    av = dimensions(vector)[0] if isinstance(vector, str) else "?"
    return {
        "cve_id": cve.cve_id,
        "record_status": "withdrawn" if REJECTED.match(excerpt) else "published",
        "published_at": cve.created_at.isoformat(), "updated_at": cve.updated_at.isoformat(),
        "change": "Current public record", "affected": affected or None,
        "cvss": {"version": version, "score": score} if score else None,
        "epss": {"percent": pct, "date": public_text(epss.get("date"), 10) or None} if pct is not None else None,
        "kev": {"dateAdded": public_text(kev, 10)} if kev else None,
        "evidence": [{"id": "S1", "publisher": "OpenCVE", "date": cve.updated_at.date().isoformat(),
                      "title": title or None, "excerpt": excerpt or title or None,
                      "cvss_attack_vector": dict(VECTOR)[av] if av != "?" else None}],
    }


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise InvalidOutput("Duplicate JSON field.")
        result[key] = value
    return result


def numeric_tokens(text):
    return set(NUMBER.findall("".join(str(unicodedata.decimal(c, c)) for c in text)))


def validate(raw, record):
    if not isinstance(raw, str) or len(raw) > 16000:
        raise InvalidOutput("Missing or oversized response.")
    try:
        obj = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise InvalidOutput("Expected one JSON object.") from None
    if not isinstance(obj, dict) or set(obj) not in (KEYS, KEYS | {"analysis_fa"}) or type(obj["review_required"]) is not bool:
        raise InvalidOutput("Incorrect Persian email schema.")
    if obj["cve_id"] != record["cve_id"]:
        raise InvalidOutput("CVE identifier mismatch.")
    actions, gaps = obj["actions_fa"], obj["uncertainties_fa"]
    if not isinstance(actions, list) or not 1 <= len(actions) <= 5 or not isinstance(gaps, list) or len(gaps) > 6:
        raise InvalidOutput("Incorrect action or uncertainty list.")
    fields = {k: obj[k] for k in FIELDS}
    if "analysis_fa" in obj:
        fields["analysis_fa"] = obj["analysis_fa"]
    fields.update({f"actions_fa[{i}]": a for i, a in enumerate(actions)})
    numbers = numeric_tokens(dump(record))
    for value in [*fields.values(), *gaps]:
        if not isinstance(value, str) or not PERSIAN.search(value):
            raise InvalidOutput("Expected Persian in every text field.")
        if (len(value) > 1200 or LINK.search(value) or re.search(r"[<>@\x60#*\\]|!\[|\]\(|[\u2028\u2029]", value)
                or any(unicodedata.category(c).startswith("C") and c != "\u200c" for c in value)):
            raise InvalidOutput("Unexpected markup, address or control character.")
        if numeric_tokens(value) - numbers or set(IDENTIFIER.findall(value)) - {record["cve_id"]}:
            raise InvalidOutput("Unexpected number, version or identifier.")
    if "analysis_fa" in obj:
        from .analysis import explicit_claims
        explicit_claims(dict(fields, uncertainties=" ".join(gaps)), record)
        if len(obj["analysis_fa"].split()) > 180:
            raise InvalidOutput("Detailed analysis exceeds 180 words.")
    body = [obj[k] for k in FIELDS[1:4]] + actions + gaps
    if len(obj["subject_fa"]) > 110 or len(obj["chat_fa"]) > 450 or len(" ".join(body).split()) > 180:
        raise InvalidOutput("Email or chat exceeds the length limit.")
    refs = obj["evidence_ids"]
    valid = {e["id"] for e in record["evidence"]}
    required = set(fields) - {"subject_fa", "chat_fa"}
    if not isinstance(refs, list) or len(refs) > len(fields):
        raise InvalidOutput("Missing citations.")
    seen = set()
    for r in refs:
        if (not isinstance(r, dict) or set(r) != {"field", "ids"} or not isinstance(r["field"], str)
                or r["field"] not in fields or r["field"] in seen or not isinstance(r["ids"], list)
                or not r["ids"] or not all(isinstance(s, str) and s in valid for s in r["ids"])):
            raise InvalidOutput("Unknown evidence or citation field.")
        if "analysis_fa" in obj:
            cited = [e for e in record["evidence"] if e["id"] in r["ids"]]
            words = " ".join(str(e.get(k) or "") for e in cited for k in ("title", "excerpt"))
            allowed = numeric_tokens(words + " " + record["cve_id"] + " " + dump(record.get("affected")))
            if numeric_tokens(fields[r["field"]]) - allowed:
                raise InvalidOutput("A number or version is absent from the cited evidence.")
        seen.add(r["field"])
    if required - seen:
        raise InvalidOutput("Each technical section and action needs a citation.")
    if record["record_status"] == "withdrawn" and not obj["subject_fa"].startswith("اصلاحیه"):
        raise InvalidOutput("Withdrawal needs a correction subject.")
    if gaps or not record["affected"] or record["record_status"] == "withdrawn":
        obj["review_required"] = True
    return obj

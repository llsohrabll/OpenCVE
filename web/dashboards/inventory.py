"""Preview bounded private imports. Inventory changes require a separate, serialized confirmation."""
import csv
import hashlib
import io
import json
import re
from collections import Counter
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from organizations.models import Organization
from dashboards.operations import Asset, ImportBatch

FIELDS = "asset_id vendor product version environment exposure owner platform package build importance advisory action".split()
REQUIRED = FIELDS[:7]
MAX_FILE = 1024*1024
MAX_ROWS = 500


def normalize(value):
    return re.sub(r"\s+", "_", value.strip().casefold())


def components(doc, defaults):
    if doc.get("bomFormat") == "CycloneDX":
        items = doc["components"]
        source = "CycloneDX"
    elif str(doc.get("spdxVersion","")).startswith("SPDX-2."):
        items = doc["packages"]
        source = "SPDX"
    else:
        raise ValueError("Choose CycloneDX or SPDX 2.x JSON.")
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,48}", defaults.get("prefix","")):
        raise ValueError("Use a stable system ID for this SBOM, up to 48 letters, digits, dots, dashes or underscores.")
    if not isinstance(items,list):
        raise ValueError("Expected a list of components.")
    rows = []
    remaining = list(reversed(items))
    while remaining:
        item = remaining.pop()
        if not isinstance(item,dict) or len(remaining)+len(rows)>=MAX_ROWS:
            raise ValueError("Invalid component or too many rows.")
        name = item.get("name","")
        supplier = item.get("supplier") or ""
        if isinstance(supplier,dict):
            supplier = supplier.get("name","")
        vendor = item.get("group") or supplier.removeprefix("Organization: ") or item.get("publisher","")
        package = item.get("purl","")
        if source=="SPDX":
            package = next((r.get("referenceLocator","") for r in item.get("externalRefs",[])
                            if r.get("referenceType")=="purl"),"")
        else:
            remaining.extend(reversed(item.get("components",[])))
        identity = f"{vendor}/{name}".casefold()
        code = defaults["prefix"]+"-"+hashlib.sha256(identity.encode()).hexdigest()[:16]
        rows.append(dict(asset_id=code,vendor=vendor,product=name,package=package,
                         version=item.get("version") or item.get("versionInfo",""),
                         **{k:defaults.get(k,"") for k in ("owner","environment","exposure","importance","platform")}))
    return source,rows


def parse_upload(upload, defaults):
    if not upload or upload.size>MAX_FILE:
        raise ValueError("Upload a UTF-8 CSV or JSON file up to 1 MiB.")
    try:
        text = upload.read(MAX_FILE+1).decode("utf-8-sig")
        if text.lstrip().startswith("{"):
            source, rows = components(json.loads(text),defaults)
        else:
            reader = csv.DictReader(io.StringIO(text,newline=""),strict=True)
            names = reader.fieldnames or []
            if not set(REQUIRED)<=set(names) or len(names)!=len(set(names)) or set(names)-set(FIELDS):
                raise ValueError("Use the template column names and include every required header.")
            source,rows = "CSV", []
            for row in reader:
                if len(rows)>=MAX_ROWS:
                    raise ValueError("Split files into batches of up to 500 records.")
                rows.append(row)
    except (csv.Error,UnicodeError,KeyError,AttributeError,TypeError,RecursionError,json.JSONDecodeError):
        raise ValueError("Invalid UTF-8 CSV or SBOM JSON. Check the file format and field types.") from None
    if not rows or len(rows)>MAX_ROWS:
        raise ValueError("Supply between 1 and 500 inventory rows.")
    return f"{source} · {upload.name[:150]} · {hashlib.sha256(text.encode()).hexdigest()[:16]}", rows


def clean(row):
    if None in row or any(not isinstance(v,str) or len(v)>240 or any(not c.isprintable() for c in v)
                          for v in row.values()):
        raise ValueError("Check columns, text and field lengths (maximum 240 characters).")
    result = {k:row.get(k,"").strip() for k in FIELDS}
    if not re.fullmatch(r"[\w.-]{1,120}",result["asset_id"]):
        raise ValueError("Invalid asset ID. Use letters, digits, dots, dashes or underscores.")
    action = result.pop("action").lower() or "upsert"
    if action not in ("upsert","remove"):
        raise ValueError("Use upsert or remove.")
    if action=="remove":
        return result["asset_id"],None
    missing = [k for k in REQUIRED if not result[k] or result[k].casefold() in ("noassertion","none")]
    if missing:
        raise ValueError("Missing "+", ".join(missing))
    for k in ("vendor","product"):
        result[k]=normalize(result[k])
        if "$" in result[k] or result[k] in ("*","-"):
            raise ValueError("Use exact catalog identifiers.")
    result["exposure"] = result["exposure"].lower()
    result["importance"] = result["importance"].lower() or "normal"
    if result["exposure"] not in ("internet-facing","internal","isolated","unknown"):
        raise ValueError("Exposure must be internet-facing, internal, isolated or unknown.")
    if result["importance"] not in ("critical","high","normal","low"):
        raise ValueError("Importance must be critical, high, normal or low.")
    return result.pop("asset_id"),result


def preview(org,project,user,upload,defaults):
    source,rows = parse_upload(upload,defaults)
    codes = Counter(str(r.get("asset_id","")).strip() for r in rows)
    known = {a.code:a for a in Asset.objects.filter(organization=org,code__in=list(codes))}
    errors, changes = [],[]
    for i,row in enumerate(rows,1):
        try:
            code,data = clean(row)
            if codes[code]>1:
                raise ValueError("Duplicate asset ID in file.")
            asset = known.get(code)
            if asset and asset.project_id!=project.pk:
                raise ValueError("Asset ID reserved in another project. Use its original project.")
            previous = asset.data if asset and asset.active else None
            if previous is None and data is None:
                raise ValueError("No active asset to remove.")
            if data:
                data["source"]=source
            unchanged = previous and data and all(previous.get(k)==v for k,v in data.items() if k!="source")
            action = "Unchanged" if unchanged else "Remove" if data is None else "Update" if previous else "New"
            changes.append(dict(code=code,action=action,before=previous,after=data))
        except ValueError as exc:
            code=str(row.get("asset_id",""))[:120].replace("\x00","")
            errors.append([i,code,str(exc)])
    return ImportBatch.objects.create(organization=org,project=project,actor=user,source=source,
                                      changes=changes,errors=errors)


@transaction.atomic
def apply_batch(org,batch,user,undo=False):
    Organization.objects.select_for_update().get(pk=org.pk)
    batch = ImportBatch.objects.select_for_update().get(organization=org,pk=batch.pk)
    if batch.undone or bool(batch.applied)!=undo or not batch.project.active:
        raise ValueError("This batch is no longer available.")
    if not undo and (batch.actor_id!=user.pk or batch.created_at<now()-timedelta(hours=1)):
        raise ValueError("Preview the file again before importing it.")
    changes = [r for r in batch.changes if r["action"]!="Unchanged"]
    if not changes:
        raise ValueError("This file makes no changes.")
    for row in changes:
        before,after = row["before"],row["after"]
        if undo:
            before,after=after,before
        asset = Asset.objects.select_for_update().filter(organization=org,code=row["code"]).first()
        if (asset and asset.project_id!=batch.project_id) or (asset.data if asset and asset.active else None)!=before:
            raise ValueError("Assets changed after this preview. Undo newer changes first or preview again.")
        if asset is None:
            asset = Asset(organization=org,project=batch.project,code=row["code"])
        else:
            asset.findings.update(active=False)
        asset.active=bool(after)
        asset.data=after or {}
        asset.cursor={}
        asset.error=False
        asset.checked=asset.scanned=None
        asset.save()
    if undo:
        batch.undone=now()
        batch.reversed_by=user.get_username()
    else:
        batch.applied=now()
    batch.save()
    return len(changes)

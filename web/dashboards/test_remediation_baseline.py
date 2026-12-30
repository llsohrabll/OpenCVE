"""Run unchanged against 1.1.0 and the candidate. Exercise only shared interfaces."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import resolve, reverse
from django.utils.timezone import now

from cves.models import Cve
from dashboards import inventory, triage
from dashboards.notify import smart
from dashboards.notify.models import Dispatch
from dashboards.operations import Asset, Policy
from organizations.models import Membership, Organization
from projects.models import Project, ProjectMembership
from users.models import User

FIXTURES = Path(__file__).parent / "remediation" / "fixtures"
MANIFEST = {
    "relay.json": "ec4f88ec118d1423c459a4b711b3b807cebd20271a3f051349802ca17e5d4e1a",
    "expected.json": "a39312b697462e8db7b2c4be06a189aad120f02bb6f1c8efcfa9d3a5ebeeaa19",
}


def frozen(name):
    raw = (FIXTURES / name).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != MANIFEST[name]:
        raise AssertionError(f"Unreviewed change to the frozen fixture {name}")
    return json.loads(raw)


def tenant(name):
    project = Project.objects.create(organization=Organization.objects.create(name=name),
                                     name="Relay", subscriptions={"vendors": ["northstar"]})
    user = User.objects.create(username=f"owner-{name}")
    Membership.objects.create(user=user, organization=project.organization, role="owner",
                              date_joined=now())
    fields = ["asset_id", "vendor", "product", "version", "environment",
              "exposure", "owner", "platform"]
    rows = [",".join(fields)]
    for item in frozen("relay.json")["occurrences"]:
        if item["organization"] == name:
            rows.append(",".join([item["code"], item["vendor"], item["product"],
                                  item["version"], "lab", "internal", "Ops", item["platform"]]))
    upload = SimpleUploadedFile("relay.csv", "\n".join(rows).encode())
    batch = inventory.preview(project.organization, project, user, upload, {})
    if batch.errors:
        raise AssertionError(batch.errors)
    inventory.apply_batch(project.organization, batch, user)
    return user, project, batch


class FrozenBaseline(TestCase):
    def setUp(self):
        self.target = frozen("expected.json")["baseline"]
        self.owner, self.project, self.batch = tenant("North")
        self.other, self.south, self.foreign_batch = tenant("South")

    def codes(self, user):
        self.client.force_login(user)
        response = self.client.get("/inventory/")
        self.assertEqual(response.status_code, 200)
        items = response.context["items"]
        codes = [item.code for item in items]
        self.assertEqual(items.paginator.count, len(codes))
        return codes

    def test_bas_01_overlap_does_not_grant_access(self):
        self.assertEqual(self.codes(self.owner), self.target["north_inventory"])
        self.assertEqual(self.client.get("/attention/?asset=F").status_code, 404)
        foreign = reverse("asset_batch", kwargs={"batch_id": self.foreign_batch.pk})
        self.assertEqual(self.client.get(foreign).status_code, 404)
        self.assertEqual(self.codes(self.other), self.target["south_inventory"])
        self.assertEqual(self.client.get("/attention/?asset=A").status_code, 404)
        viewer = User.objects.create(username="analyst")
        member = Membership.objects.create(user=viewer, organization=self.project.organization,
                                           role="member", date_joined=now())
        self.assertEqual(self.codes(viewer), self.target["viewer_no_project"])
        access = ProjectMembership.objects.create(membership=member, project=self.project, role="viewer")
        self.assertEqual(self.codes(viewer), self.target["north_inventory"])
        access.delete()
        self.assertEqual(self.codes(viewer), [])

    def test_bas_02_catalog_routes_permissions_deadlines_and_alerts(self):
        Cve.objects.create(cve_id="CVE-2026-8001",
                           vendors=["northstar", "northstar$PRODUCT$relay"])
        self.assertEqual(Cve.objects.count(), self.target["catalog_count"])
        for path in self.target["public_login_required"]:
            self.assertEqual(self.client.get(path).status_code, 302)
        for name in self.target["route_names"]:
            self.assertEqual(resolve(reverse(name)).url_name, name)
        clock = datetime(2026, 1, 15, 9, tzinfo=timezone.utc)
        policy = Policy(organization=self.project.organization)
        with patch.object(triage, "now", return_value=clock):
            self.assertEqual([(triage.deadline(policy, level) - clock.date()).days
                              for level in (1, 2, 3)], self.target["days"])
        route = SimpleNamespace(automation={k: v[1] for k, v in smart.CONDITIONS.items()},
                                scanned=None)
        actions = []
        for event, score in (("kev", 1), ("new", 9.5), ("new", 7.1),
                             ("new", 5.2), ("new", 2.1), ("new", 0)):
            row = SimpleNamespace(latest=clock, matches=[{"event_times": {event: clock}}])
            facts = {"record_status": "published", "cvss": {"score": score}, "kev": event == "kev"}
            actions.append(smart.decide(route, row, facts, set())[0])
        self.assertEqual(actions, self.target["default_actions"])
        self.assertFalse(Dispatch.objects.exists())

    def test_bas_09_frozen_manifest_scope_and_labels(self):
        fixture = frozen("relay.json")
        outcomes = frozen("expected.json")
        self.assertEqual([x["code"] for x in fixture["occurrences"]], list("ABCDEF"))
        self.assertEqual(list(outcomes["revision2"]), list("ABCDEF"))
        self.assertEqual([x["revision"] for x in fixture["revisions"]], [1, 2, 3])
        self.assertEqual(Asset.objects.filter(data__product="relay").count(), 6)
        self.assertEqual(outcomes["timeline"][-1], ["13:00", "0/3", "N/A"])

"""A–F exercise with a frozen clock, actual private imports and real revision history."""
from dataclasses import replace
from datetime import datetime, timedelta
from unittest.mock import patch

from django.db import transaction
from django.test import TestCase

from dashboards.notify.models import Dispatch
from dashboards.operations import Asset
from dashboards.remediation import parser, proof, replay
from dashboards.remediation.models import AdvisoryPartition, AdvisoryRevision
from dashboards.test_remediation import body
from dashboards.test_remediation_baseline import frozen, tenant


class ScopedProof(TestCase):
    def setUp(self):
        self.data = frozen("relay.json")
        self.target = frozen("expected.json")
        self.owner, self.project, _ = tenant("North")
        self.outside, self.other, _ = tenant("South")
        self.org = self.project.organization
        self.part = AdvisoryPartition.objects.create(
            project=self.project, organization=self.org, source=parser.SOURCE,
            scope="licensed-test", enabled=True,
        )
        self.assets = {a.code: a for a in Asset.objects.all()}
        self.rows = []
        start = self.at("09:00")
        for item in self.data["occurrences"]:
            asset = self.assets[item["code"]]
            self.rows.append(proof.Observation(
                self.part.pk, asset.pk, proof.COLLECTOR, 1, start, start,
                item["version"], item["running"], item["platform"], "amd64", "relay-server",
            ))
        self.events = []
        for record in self.data["observations"]:
            stamp = self.at(record["time"])
            original = next(o for o in self.rows if o.asset_id == self.assets[record["asset"]].pk)
            self.events.append(replace(
                original, collected=stamp, received=stamp, sequence=2,
                collector=proof.COLLECTOR if record["trusted"] else "manual",
                installed=record["running"], active=record["running"],
            ))

    def at(self, label):
        hour, minute = map(int, label.split(":"))
        return datetime.fromisoformat(self.data["clock"].replace("Z", "+00:00")).replace(
            hour=hour, minute=minute
        )

    def publish(self, number, stamp, **kwargs):
        record = {**self.data["revisions"][number - 1], **kwargs}
        with patch.object(replay.timezone, "now", return_value=stamp):
            run = replay.acquire(self.part.pk)
            result = replay.submit(run, 1, body(record, self.data["branchStatement"]),
                                   final_cursor=f"revision-{number}")
        self.assertEqual(result.state, "complete")

    def snapshot(self, stamp, rows=None):
        return proof.snapshot(self.owner, self.org, self.part.pk,
                              self.rows + self.events if rows is None else rows, as_of=stamp)

    def exercise(self, observations):
        snapshots, groups = {}, {}
        earlier = None
        for label, exposed, actionable in self.target["timeline"]:
            stamp = self.at(label)
            version = {"09:00": 1, "10:00": 2, "10:05": 2, "13:00": 3}.get(label)
            if version:
                self.publish(version, stamp)
            current = self.snapshot(stamp, observations)
            self.assertEqual(current.ratios, (exposed, actionable), label)
            self.assertEqual([d.code for d in current.decisions], list("ABCDE"))
            groups[label] = proof.changes(earlier, current)
            snapshots[label] = earlier = current
        return snapshots, groups

    def test_prf_01_to_06_14_19_full_timeline_and_historical_replay(self):
        point = transaction.savepoint()
        snapshots, groups = self.exercise(self.rows + self.events)
        after = {d.code: d.status for d in snapshots["10:00"].decisions}
        self.assertEqual(after, {k: v for k, v in self.target["revision2"].items() if k != "F"})
        self.assertEqual([label for label, events in groups.items() if events], ["10:00", "13:00"])
        for label, kind in (("10:00", "fix"), ("13:00", "correction")):
            [(key, codes)] = groups[label]
            self.assertEqual((key[0], codes), (kind, ("A", "B")))
        self.assertEqual(snapshots["11:00"].decisions, snapshots["12:00"].decisions)
        self.assertEqual([d.status for d in snapshots["12:10"].decisions[:2]], ["verified"] * 2)
        self.assertEqual([d.reason for d in snapshots["13:00"].decisions[:2]], ["remedy_withdrawn"] * 2)
        self.assertEqual(AdvisoryRevision.objects.count(), 4)
        # Rewind the disposable DB to the pre-import checkpoint. The same source
        # and observation cutoffs must agree even if input arrives in reverse order.
        transaction.savepoint_rollback(point)
        again, replayed = self.exercise(list(reversed(self.rows + self.events)))
        self.assertEqual((again, replayed), (snapshots, groups))
        current = self.snapshot(self.at("14:00"))
        self.assertEqual(current.ratios, ("0/3", "N/A"))
        self.assertEqual(snapshots["11:00"].ratios, ("1/3", "1/2"))
        self.assertFalse(proof.changes(again["13:00"], current))
        self.assertFalse(Dispatch.objects.exists())

    def test_prf_09_release_scope_and_issuer_replacement(self):
        self.publish(2, self.at("10:00"))
        after = self.at("12:10")
        self.assertEqual(self.snapshot(after).ratios, ("2/3", "2/2"))
        for field, value in (("active", "4.3.8-1"), ("installed", "4.1"),
                             ("platform", "Meridian 13"), ("architecture", "arm64"),
                             ("package", "unrelated")):
            rows = self.rows + [replace(self.events[0], **{field: value})]
            self.assertEqual(self.snapshot(after, rows).decisions[1].status, "review")
        replacement = self.data["revisions"][1]
        self.publish(3, self.at("13:00"), scope={**replacement["scope"], "branch": "4.3"},
                     remediation=replacement["remediation"])
        # A newer, narrower scope supersedes the earlier branch. No fallback.
        self.assertEqual(self.snapshot(self.at("13:10")).ratios, ("0/3", "N/A"))

    def test_prf_11_12_observation_expiry_and_revocation(self):
        self.publish(2, self.at("10:00"))
        expired = self.at("12:10") + timedelta(days=7)
        self.publish(2, expired)
        replayed = self.rows + self.events + [replace(self.events[-1], received=expired)]
        result = self.snapshot(expired, replayed)
        self.assertEqual(result.ratios, ("0/3", "0/2"))
        self.assertEqual(result.decisions[0].reason, "stale_observation")
        refreshed = replace(self.events[-1], sequence=3, received=expired, collected=expired)
        self.assertEqual(self.snapshot(expired, replayed + [refreshed]).ratios, ("1/3", "1/2"))
        run = replay.acquire(self.part.pk)
        replay.interrupt(run, "revoked_identity")
        self.assertEqual(self.snapshot(expired, replayed + [refreshed]).ratios, ("0/3", "N/A"))

    def test_prf_17_conflicts_and_unrelated_organization(self):
        self.publish(2, self.at("10:00"))
        mark = self.at("12:10")
        update = self.events[-1]
        for obs in (replace(update, sequence=3, collected=mark + timedelta(minutes=5)),
                    replace(update, collector="manual"), replace(update, partition_id=self.project.pk)):
            self.assertEqual(self.snapshot(mark, self.rows + [obs]).decisions[0].status,
                             "update_needed")
        conflicting = replace(update, active="4.2.7-2")
        result = self.snapshot(mark, self.rows + [update, conflicting])
        self.assertEqual(result.decisions[0].status, "review")
        with self.assertRaises(AdvisoryPartition.DoesNotExist):
            proof.snapshot(self.outside, self.org, self.part.pk, self.rows, as_of=mark)
        self.assertEqual(self.snapshot(mark).decisions[3].reason, "unknown_product")
        asset = self.assets["A"]
        asset.data = {**asset.data, "platform": "unknown"}
        asset.save()
        self.assertEqual(self.snapshot(mark).decisions[0].status, "review")

    def test_new_negative_evidence_reopens_without_mutating_previous_results(self):
        self.publish(2, self.at("10:00"))
        verified = self.snapshot(self.at("12:10"))
        mark = self.at("12:30")
        proof_of_rollback = replace(self.rows[0], sequence=3, collected=mark, received=mark)
        result = self.snapshot(mark, self.rows + self.events + [proof_of_rollback])
        self.assertEqual(result.decisions[0].status, "update_needed")
        self.assertEqual(verified.decisions[0].status, "verified")
        self.assertEqual(verified.ratios, ("2/3", "2/2"))
        self.assertEqual(result.ratios, ("1/3", "1/2"))

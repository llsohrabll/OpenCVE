"""Private, network-free fixture checks for baseline coverage and advisory replay."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event
from unittest.mock import patch

from django.contrib.auth.models import AnonymousUser
from django.db import IntegrityError, connections, transaction
from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from dashboards.notify.models import Dispatch
from dashboards.operations import Asset
from dashboards.remediation import parser, replay
from dashboards.remediation.models import (
    AdvisoryCapability, AdvisoryJob, AdvisoryPartition, AdvisoryRevision, AdvisoryRun,
)
from dashboards.test_remediation_baseline import frozen, tenant
from organizations.models import Membership
from projects.models import ProjectMembership
from users.models import User


def body(*records):
    return json.dumps(records).encode()


class AdvisoryReplay(TestCase):
    def setUp(self):
        self.owner, self.project, _ = tenant("North")
        self.org = self.project.organization
        self.source = AdvisoryPartition.objects.create(
            project=self.project, organization=self.org, source=parser.SOURCE,
            scope="licensed-test", enabled=True,
        )
        self.fixture = frozen("relay.json")
        self.first, self.fix, self.retract = self.fixture["revisions"]
        self.other = self.fixture["branchStatement"]

    def publish(self, *records, cursor="one"):
        run = replay.acquire(self.source.pk)
        return replay.submit(run, 1, body(*records), final_cursor=cursor)

    def test_bas_04_capabilities_never_propagate(self):
        keys = dict(product="Relay", model="Edge", branch="4.2", platform="Meridian 12")
        with self.assertRaises(IntegrityError), transaction.atomic():
            AdvisoryCapability.objects.create(partition=self.source, level=4, **keys)
        AdvisoryCapability.objects.create(
            partition=self.source, level=4, proof_source="lab-active-state", **keys,
        )
        AdvisoryCapability.objects.create(
            partition=self.source, level=2, **{**keys, "branch": "4.1"},
        )

        def level(**overrides):
            return AdvisoryCapability.level_for(self.owner, self.org, self.source.pk,
                                                **{**keys, **overrides})
        self.assertEqual(level(), 4)
        self.assertEqual(level(branch="4.1"), 2)
        for field in keys:
            self.assertEqual(level(**{field: "unregistered"}), 0)
        self.assertEqual(level(model=""), 0)

    def test_bas_06_private_revisions_and_entitlements(self):
        self.publish(self.fix)
        outside, south, _ = tenant("South")
        viewer = User.objects.create(username="reader")
        member = Membership.objects.create(user=viewer, organization=self.org,
                                           role="member", date_joined=timezone.now())
        for user, org in ((AnonymousUser(), self.org), (outside, self.org),
                          (outside, south.organization), (viewer, self.org), (self.owner, None)):
            self.assertFalse(AdvisoryPartition.visible(user, org).exists())
            self.assertFalse(AdvisoryRevision.visible(user, org).exists())
        link = ProjectMembership.objects.create(membership=member, project=self.project, role="viewer")
        self.assertEqual(AdvisoryRevision.visible(viewer, self.org).get().statement, self.fix)
        link.delete()
        self.assertFalse(AdvisoryRevision.visible(viewer, self.org).exists())
        self.assertEqual(AdvisoryRevision.visible(self.owner, self.org).count(), 1)
        self.assertNotContains(self.client.get("/overview/"), self.fix["evidence_key"])
        self.assertFalse(Dispatch.objects.exists())

    def test_disabled_and_invalid_scope_are_ineligible(self):
        part = AdvisoryPartition.objects.create(project=self.project, organization=self.org,
                                                source=parser.SOURCE, scope="other")
        self.assertFalse(part.enabled)
        with self.assertRaises(replay.Unavailable):
            replay.acquire(part.pk)
        _, south, _ = tenant("South")
        part.organization = south.organization
        part.enabled = True
        part.save()
        with self.assertRaises(replay.Unavailable):
            replay.acquire(part.pk)

    def test_src_01_two_page_snapshot_and_semantic_replay(self):
        for index in range(2):
            run = replay.acquire(self.source.pk)
            replay.submit(run, 1, body(self.fix))
            result = replay.submit(run, 2, body(self.other), final_cursor="full")
            self.assertEqual((result.state, result.count, result.output_cursor), ("complete", 2, "full"))
        self.assertEqual(AdvisoryRevision.objects.count(), 2)
        self.assertEqual(AdvisoryJob.objects.count(), 2)
        self.assertEqual(AdvisoryRun.objects.count(), 2)
        self.assertFalse(Dispatch.objects.exists())

    def test_src_02_03_interruption_overlap_and_resume(self):
        self.publish(self.first)
        self.source.refresh_from_db()
        prior = self.source.complete_at
        run = replay.acquire(self.source.pk)
        replay.submit(run, 1, body(self.fix))
        failed = replay.interrupt(run, "transport error containing private details")
        self.source.refresh_from_db()
        self.assertEqual(failed.next_page, 2)
        self.assertEqual(self.source.incident, "incomplete")
        self.assertEqual(self.source.complete_at, prior)
        self.assertEqual(self.source.cursor, "one")
        self.assertEqual(AdvisoryRevision.objects.get().number, 1)
        result = replay.submit(run, 2, body(self.other, self.fix), final_cursor="two")
        self.assertEqual(result.output_cursor, "two")
        self.assertEqual(result.count, 2)
        self.assertEqual(AdvisoryRevision.objects.count(), 3)
        self.assertEqual(AdvisoryJob.objects.count(), 3)

    def test_src_05_uncached_or_other_scope_is_not_fresh(self):
        run = replay.acquire(self.source.pk)
        result = replay.interrupt(run, "unchanged")
        self.source.refresh_from_db()
        self.assertIsNone(self.source.complete_at)
        self.assertEqual(result.reason, "full_retrieval_required")
        self.publish(self.fix)
        run = replay.acquire(self.source.pk)
        AdvisoryPartition.objects.filter(pk=self.source.pk).update(scope="another-license")
        with self.assertRaises(replay.Unavailable):
            replay.submit(run, 1, body(self.fix), final_cursor="two")
        with self.assertRaises(replay.Unavailable):
            replay.process_next(self.source.pk)

    def test_src_07_08_denied_trust_never_falls_back(self):
        for reason in ("expired_credential", "revoked_identity", "signature_required",
                       "invalid_signature"):
            part = AdvisoryPartition.objects.create(project=self.project, organization=self.org,
                                                   source=parser.SOURCE, scope=reason, enabled=True)
            run = replay.acquire(part.pk)
            replay.submit(run, 1, body(self.fix))
            failed = replay.interrupt(run, reason)
            part.refresh_from_db()
            self.assertEqual(failed.state, "quarantined")
            self.assertEqual(failed.staged, {})
            self.assertTrue(part.paused)
            with self.assertRaises(replay.Unavailable):
                replay.acquire(part.pk)
        self.assertFalse(AdvisoryRevision.objects.exists())
        self.assertFalse(AdvisoryJob.objects.exists())

    def test_src_09_10_reject_unknown_fields_media_and_oversize(self):
        for payload, media in (
            (body({**self.fix, "required": ["unsupported"]}), "application/json"),
            (body({**self.fix, "remediation": {"type": "future"}}), "application/json"),
            (body(self.fix), "text/html"),
            (b" " * (parser.MAX_BYTES + 1), "application/json"),
            (b"<feed/>", "application/xml"),
            (b"<feed/>", "application/json"),
            (b'[{"issuer":"A","issuer":"B"}]', "application/json"),
        ):
            run = replay.acquire(self.source.pk)
            replay.submit(run, 1, body(self.first))
            with patch("socket.socket.connect") as network:
                failed = replay.submit(run, 2, payload, media_type=media, final_cursor="x")
            network.assert_not_called()
            self.assertEqual(failed.state, "quarantined")
            self.assertFalse(AdvisoryRevision.objects.exists())
            self.assertFalse(AdvisoryJob.objects.exists())

    def test_src_11_fence_blocks_expired_workers(self):
        stale = replay.acquire(self.source.pk)
        with self.assertRaises(replay.Unavailable):
            replay.acquire(self.source.pk)
        AdvisoryPartition.objects.filter(pk=self.source.pk).update(lease_until=timezone.now())
        self.publish(self.fix, cursor="new")
        with self.assertRaises(replay.Unavailable):
            replay.submit(stale, 1, body(self.first), final_cursor="old")
        self.source.refresh_from_db()
        self.assertEqual(self.source.cursor, "new")
        self.assertEqual(AdvisoryRevision.objects.get().number, 2)
        self.assertEqual(AdvisoryJob.objects.count(), 1)

    def test_src_12_restart_recovers_invalidation_once_for_own_project(self):
        _, south, _ = tenant("South")
        self.publish(self.fix)
        self.assertIsNone(AdvisoryJob.objects.get().processed_at)
        # Simulate the worker exiting between atomic publication and processing.
        with patch.object(AdvisoryJob, "save", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                replay.process_next(self.source.pk)
        self.assertIsNone(AdvisoryJob.objects.get().processed_at)
        processed = replay.process_next(self.source.pk)
        expected = Asset.objects.filter(project=self.project, data__vendor="northstar")
        self.assertCountEqual(processed.affected_assets, [str(a.pk) for a in expected])
        self.assertNotIn(str(Asset.objects.get(project=south).pk), processed.affected_assets)
        self.assertIsNone(replay.process_next(self.source.pk))
        self.assertFalse(Dispatch.objects.exists())

    def test_src_13_backdated_correction_invalidates_original_and_new_scope(self):
        self.publish(self.first)
        original = AdvisoryRevision.objects.get()
        corrected = {**self.fix, "published": "2021-01-15T00:00:00Z",
                     "scope": {**self.fix["scope"], "branch": "4.3"}}
        self.publish(corrected, cursor="full-reconciliation")
        revised = AdvisoryRevision.objects.get(number=2)
        self.assertEqual(revised.previous_id, original.pk)
        self.assertLess(revised.published, original.published)
        job = AdvisoryJob.objects.get(revision=revised)
        self.assertEqual(job.scopes, [self.first["scope"], corrected["scope"]])

    def test_src_14_disappearance_withholds_incomplete_snapshot(self):
        self.publish(self.first, self.other)
        result = self.publish(self.fix, cursor="incomplete")
        self.assertEqual(result.state, "incomplete")
        self.source.refresh_from_db()
        self.assertEqual(self.source.missing, [self.other["advisory"]])
        self.assertEqual(self.source.cursor, "one")
        self.assertEqual(AdvisoryRevision.objects.count(), 2)
        with self.assertRaises(replay.Unavailable):
            replay.process_next(self.source.pk)
        self.publish(self.fix, self.other, cursor="complete")
        self.publish(self.retract, self.other, cursor="withdrawal")
        history = AdvisoryRevision.objects.filter(external_id=self.fix["advisory"]).order_by("number")
        self.assertEqual([r.statement for r in history], self.fixture["revisions"])
        self.assertNotEqual(history[1].digest, history[2].digest)

    def test_same_revision_conflict_and_no_partial_publication(self):
        self.publish(self.first)
        conflict = {**self.first, "published": "2025-01-15T09:00:00Z"}
        result = self.publish(self.other, conflict)
        self.assertEqual(result.reason, "revision_conflict")
        self.assertEqual(AdvisoryRevision.objects.get().statement, self.first)
        self.assertEqual(AdvisoryJob.objects.count(), 1)

    def test_atomic_job_publication_and_staleness(self):
        run = replay.acquire(self.source.pk)
        with patch.object(AdvisoryJob.objects, "create", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                replay.submit(run, 1, body(self.first), final_cursor="new")
        self.source.refresh_from_db()
        self.assertEqual(self.source.cursor, "")
        self.assertFalse(AdvisoryRevision.objects.exists())
        replay.submit(run, 1, body(self.first), final_cursor="new")
        AdvisoryPartition.objects.filter(pk=self.source.pk).update(
            complete_at=timezone.now() - timedelta(hours=6)
        )
        with self.assertRaises(replay.Unavailable):
            replay.process_next(self.source.pk)


class CommittedReplay(TransactionTestCase):
    """Use distinct PostgreSQL connections and real transaction boundaries."""
    def test_expired_worker_and_restarted_consumers(self):
        _, project, _ = tenant("North")
        part = AdvisoryPartition.objects.create(
            project=project, organization=project.organization, source=parser.SOURCE,
            scope="private-replay", enabled=True,
        )
        first, fix, _ = frozen("relay.json")["revisions"]
        acquired, resume = Event(), Event()

        def delayed_worker():
            try:
                run = replay.acquire(part.pk)
                acquired.set()
                if not resume.wait(20):
                    raise TimeoutError("Second worker never published")
                replay.submit(run, 1, body(first), final_cursor="superseded")
            finally:
                connections.close_all()

        def consume():
            try:
                job = replay.process_next(part.pk)
                return job.pk if job else None
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as workers:
            delayed = workers.submit(delayed_worker)
            try:
                self.assertTrue(acquired.wait(15))
                AdvisoryPartition.objects.filter(pk=part.pk).update(lease_until=timezone.now())
                current = replay.acquire(part.pk)
                replay.submit(current, 1, body(fix), final_cursor="accepted")
            finally:
                resume.set()
            with self.assertRaises(replay.Unavailable):
                delayed.result(timeout=15)
            job = AdvisoryJob.objects.get()
            self.assertIsNone(job.processed_at)
            deliveries = [workers.submit(consume) for _ in range(2)]
            self.assertCountEqual([future.result(timeout=15) for future in deliveries], [job.pk, None])
        part.refresh_from_db()
        self.assertEqual(part.cursor, "accepted")
        self.assertEqual(AdvisoryRevision.objects.get().number, 2)
        self.assertEqual(AdvisoryJob.objects.filter(processed_at__isnull=False).count(), 1)

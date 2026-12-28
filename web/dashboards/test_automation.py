from datetime import datetime, time, timedelta, timezone
from unittest.mock import patch, PropertyMock

from django.core.management import call_command
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils.timezone import now

from changes.models import Change
from cves.models import Cve
from dashboards import test_notify as base, test_intelligence as intel
from dashboards.ai import analysis, contract, transport
from dashboards.models import SelectionPolicy
from dashboards.ai.models import AIEndpoint, AIDraftRule
from dashboards.notify import jobs, smart, providers
from dashboards.notify.models import AutomationMatch, Channel, Dispatch, NoticeRoute, Recipient
from projects.models import Project


def policy(**kw):
    return {**{k:v[1] for k,v in smart.CONDITIONS.items()}, "weekday":0, "bypass":False, "patch":True,
            "updates":True, "fallback":False, **kw}


class AutomationTests(TestCase):
    setUp = base.Notifications.setUp
    target = base.Notifications.target
    post = base.Notifications.post
    process = base.Notifications.process
    create = base.Notifications.create

    def params(self, target=None):
        return dict(project=self.project.pk, recipient=target.pk if target else "", reviewer=self.user.pk,
                    daily_at="08:30", timezone="Asia/Tehran", **policy())

    def route(self, t, **kw):
        return NoticeRoute.objects.create(project=self.project, recipient=t, mode="smart", active=True,
            policy_revision=self.policy.revision, owner=self.user, reviewer=self.user, automation=policy(**kw),
            timezone="UTC", daily_at=time(8,30), starts=now()-timedelta(days=1))

    def score(self, value):
        self.cve.metrics = {"cvssV3_1":{"data":{"score":value}}}
        self.cve.save()

    def run_for(self, state="ok"):
        ep,_ = AIEndpoint.objects.get_or_create(organization=self.org, defaults=dict(model="test", name="fixture"))
        return ep.runs.create(actor=self.user, kind="preview", state=state, project=self.project,
            revision=ep.revision, policy_revision=self.policy.revision, prompt_version=ep.prompt_version,
            cve_id=self.cve.cve_id, evidence_hash=contract.digest(analysis.enrich(self.cve)),
            draft=intel.detailed(self.cve.cve_id) if state=="ok" else {})

    def test_simulation_without_secrets_or_side_effects(self):
        self.score("9.8")
        with patch.object(providers, "contact") as bot, patch.object(transport, "request") as ai:
            self.assertContains(self.client.get(self.url, {"tab":"automation"}), "Rule builder")
            with CaptureQueriesContext(connection) as queries:
                response = self.post("preview_auto", **self.params())
            self.assertFalse(any("FOR UPDATE" in q["sql"] for q in queries))
            self.assertContains(response, "Immediate facts")
            self.assertEqual(response.context["auto_total"], 1)
            self.assertIsNone(response.context["token"])
            self.assertFalse(NoticeRoute.objects.exists())
            self.assertFalse(Dispatch.objects.exists())
            self.assertFalse(AutomationMatch.objects.exists())
            ai.assert_not_called()
            bot.assert_not_called()

    def test_preview_binding_and_no_backfill(self):
        c,t = self.target()
        values = self.params(t)
        preview = self.post("preview_auto", **values)
        self.assertContains(preview, "Confirm and enable")
        values.update(preview_token=preview.context["token"], authorize="yes")
        self.post("save_auto", **{**values, "low":"instant"})
        self.assertFalse(NoticeRoute.objects.exists())
        self.assertEqual(self.post("save_auto", **values).status_code,302)
        rule = NoticeRoute.objects.get()
        jobs.scan(rule)
        self.assertFalse(AutomationMatch.objects.exists())
        self.post("save_auto", **values)
        rule.refresh_from_db()
        self.assertEqual(rule.revision,1)
        self.assertContains(self.client.get(self.url, {"tab":"automation","edit":rule.pk}), "Edit rule")
        values["preview_token"]=self.post("preview_auto", **values).context["token"]
        self.assertEqual(self.post("save_auto", **values).status_code,302)
        rule.refresh_from_db()
        self.assertEqual(rule.revision,2)
        self.member.role="member"
        self.member.save()
        self.assertEqual(self.post("preview_auto", **self.params(t)).status_code,404)

    def test_priority_and_digest(self):
        c,t = self.target(self.smtp)
        route = self.route(t)
        self.score("9.8")
        for i,score in enumerate(("7.5","6.8","4.1","1.9",None)):
            Cve.objects.create(cve_id=f"CVE-2025-8010{i}", vendors=["demo"], description="Example service",
                metrics={"cvssV3_1":{"data":{"score":score}}} if score else {})
        jobs.scan(route)
        jobs.scan(route)
        self.assertEqual(sorted(route.decisions.values_list("action",flat=True)),
                         ["ai_daily","instant","off","off","weekly","weekly"])
        self.assertEqual(Dispatch.objects.count(),3)
        self.assertIn("9.8", self.process(c,t.address).call_args.args[2].get_body().get_content())
        Dispatch.objects.filter(kind="weekly").update(due=now())
        sent = self.process(c,t.address)
        sent.assert_called_once()
        msg = sent.call_args.args[2]
        self.assertIn("هفتگی",str(msg["Subject"]))
        self.assertEqual(msg.get_body().get_content().count("CVE-2025-80101"),4)
        self.assertEqual(Dispatch.objects.filter(state="accepted").count(),3)
        self.assertContains(self.client.get(self.url,{"tab":"history"}), "Weekly facts")

    def test_kev_beats_low_and_quiet_exception(self):
        c,t = self.target()
        route = self.route(t, bypass=True)
        route.quiet_start, route.quiet_end = time(0),time(23,59,59)
        route.save()
        self.cve.created_at=now()-timedelta(days=20)
        self.cve.metrics={"kev":{"data":{"dateAdded":now().date().isoformat()}},"cvssV3_1":{"data":{"score":"2.2"}}}
        self.cve.save()
        jobs.scan(route)
        self.assertEqual(AutomationMatch.objects.get().reason, "New CISA KEV entry")
        self.assertIn("CISA KEV",self.process(c,t.address).call_args.args[2])

    def test_approval_and_schedule(self):
        c,t = self.target()
        route = self.route(t)
        self.score("8.5")
        jobs.scan(route)
        self.assertFalse(Dispatch.objects.exists())
        run = self.run_for()
        fields = dict(route=route.pk,run=run.pk)
        page = self.client.get(self.url,dict(tab="review",**fields))
        self.assertContains(page,"Approve and queue")
        fields.update(proof=page.context["proof"],version="0")
        self.assertEqual(self.post("approve",**fields).status_code,302)
        self.post("approve",**fields)
        item = Dispatch.objects.get()
        self.assertEqual(item.kind,"daily")
        self.assertGreater(item.due,now())
        Dispatch.objects.update(due=now())
        sent = self.process(c,t.address)
        self.assertIn(run.draft["chat_fa"],sent.call_args.args[2])

    def test_fallback_is_conditional_and_rechecked(self):
        c,t = self.target()
        route = self.route(t, fallback=True)
        self.score("7.5")
        jobs.scan(route)
        AutomationMatch.objects.update(created_at=now()-timedelta(hours=1))
        jobs.scan(route)
        self.assertFalse(Dispatch.objects.exists())
        self.run_for("failed")
        jobs.scan(route)
        job = Dispatch.objects.get()
        self.assertEqual(job.decision.state,"fallback")
        record, draft = jobs.inspect(job)
        self.assertIsNone(draft)
        self.assertEqual(record["notice"],"fallback")
        self.run_for()
        Dispatch.objects.update(due=now())
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.get().state,"canceled")
        self.assertEqual(AutomationMatch.objects.get().state, "waiting")

    def test_pending_review_no_failover(self):
        c,t = self.target()
        r = self.route(t, fallback=True)
        self.score("7.5")
        jobs.scan(r)
        self.run_for("failed")
        self.run_for("held")
        AutomationMatch.objects.update(created_at=now()-timedelta(hours=1))
        jobs.scan(r)
        self.assertFalse(Dispatch.objects.exists())

    def test_project_overlap_and_separate_audiences(self):
        c,t=self.target()
        route=self.route(t)
        self.score("9.1")
        other=Project.objects.create(organization=self.org, name="Vendors",
            subscriptions={"vendors":["demo"], "products":[]})
        policy2=SelectionPolicy.objects.create(project=other, mode="all", enabled_since=route.starts)
        t.projects.add(other)
        second=NoticeRoute.objects.create(project=other, recipient=t, mode="smart", active=True,
            policy_revision=policy2.revision, owner=self.user, reviewer=self.user, automation=policy(),
            timezone="UTC", daily_at=time(8,30), starts=route.starts)
        jobs.scan(route)
        jobs.scan(second)
        self.assertEqual(Dispatch.objects.count(),1)
        self.assertEqual(second.decisions.get().state,"duplicate")
        self.process(c,error=providers.Problem("Busy",retry=15))
        self.assertEqual(Dispatch.objects.get().state,"queued")
        t.projects.remove(self.project)
        Dispatch.objects.update(due=now())
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.get().state,"canceled")

    def test_nonmaterial_refresh_keeps_weekly_digest(self):
        c,t=self.target()
        self.score("5.1")
        route=self.route(t)
        jobs.scan(route)
        self.cve.metrics["epss"]={"data":{"score":0.012}}
        self.cve.save()
        jobs.scan(route)
        Dispatch.objects.update(due=now())
        self.process(c,t.address).assert_called_once()
        self.assertEqual(Dispatch.objects.count(),1)

    def test_confirmed_failure_only_sends_public_facts(self):
        c,t=self.target()
        self.score("8.2")
        route=self.route(t, fallback=True)
        jobs.scan(route)
        self.run_for("failed")
        jobs.scan(route)
        self.assertFalse(Dispatch.objects.exists())
        AutomationMatch.objects.update(created_at=now()-timedelta(minutes=31))
        jobs.scan(route)
        Dispatch.objects.update(due=now())
        sent=self.process(c,t.address)
        self.assertIn("خلاصهٔ هوش مصنوعی در دسترس نیست",sent.call_args.args[2])
        self.assertNotIn(self.project.name,sent.call_args.args[2])

    def test_rule_pause_rechecks_then_resumes(self):
        c,t=self.target()
        route=self.route(t)
        self.score("9.4")
        jobs.scan(route)
        data=dict(route=route.pk,revision=route.revision)
        self.assertEqual(self.post("pause_rule",**data).status_code,302)
        self.assertEqual(Dispatch.objects.get().state,"held")
        self.process(c).assert_not_called()
        self.assertEqual(self.post("resume_rule",backlog="resume",**data).status_code,302)
        self.process(c,t.address).assert_called_once()

    def test_timing(self):
        _,t = self.target()
        r = self.route(t)
        monday = datetime(2026,1,5,8,30,tzinfo=timezone.utc)
        self.assertEqual(jobs.schedule(r,monday,weekly=True),monday+timedelta(days=7))
        r.quiet_start, r.quiet_end = time(23),time(9)
        self.assertEqual(jobs.schedule(r,monday),monday.replace(hour=9,minute=0))
        r.timezone="Asia/Tehran"
        self.assertEqual(jobs.schedule(r,monday,daily=True),monday.replace(hour=5,minute=30)+timedelta(days=1))

    def test_patch_requires_previous_acceptance(self):
        c,t=self.target()
        r=self.route(t)
        self.score("9.5")
        jobs.scan(r)
        self.process(c,t.address)
        self.score("2.0")
        change=Change.objects.create(cve=self.cve,path="unused",commit="",types=["references"])
        kb={"opencve":{"changes":[{"id":str(change.pk),"data":[{"type":"references",
                    "details":{"added":["https://example.org/patch/1"]}}]}]}}
        with patch.object(Cve, "kb_json", new_callable=PropertyMock, return_value=kb):
            jobs.scan(r)
            job=Dispatch.objects.get(kind="patch")
            self.assertIn("مرجع جدید",jobs.render.build(t,[jobs.inspect(job)]))
            _,other=self.target(dict(self.bot,name="Other",provider="bale"))
            second=self.route(other)
            jobs.scan(second)
            self.assertEqual(second.decisions.get().action,"off")
            self.project.subscriptions={"vendors":[],"products":[]}
            self.project.save()
            self.process(c).assert_not_called()

    def test_significant_change_supersedes(self):
        c,t=self.target()
        route=self.route(t)
        self.score("9.2")
        jobs.scan(route)
        self.process(c,t.address)
        # A half-open scan can share a clock tick with the fixture on Windows.
        change=Change.objects.create(cve=self.cve,path="unused",commit="",types=["cpes"],
                                     created_at=now()-timedelta(seconds=1))
        kb={"opencve":{"changes":[{"id":str(change.pk),"data":[{"type":"cpes",
                    "details":{"added":["example:1.0"]}}]}]}}
        with patch.object(Cve,"kb_json",new_callable=PropertyMock,return_value=kb):
            jobs.scan(route)
            self.assertEqual(route.decisions.get(state="waiting").action,"ai_daily")
            self.assertEqual(Dispatch.objects.count(),1)


class ScopedGenerationTests(TestCase):
    setUp = intel.IntelligenceTests.setUp
    prepare = intel.IntelligenceTests.prepare
    consent = intel.IntelligenceTests.consent
    post = intel.IntelligenceTests.post
    save = intel.IntelligenceTests.save
    match = intel.IntelligenceTests.match

    def test_only_draft_eligible_high_matches(self):
        ep = self.prepare()
        c = Channel.objects.create(organization=self.org,name="Example",provider="telegram",operator=self.user)
        t = Recipient.objects.create(channel=c,enabled=True,verified=now(),canonical="123456",address="123456")
        t.projects.add(self.project)
        route=NoticeRoute.objects.create(project=self.project, recipient=t, mode="smart", active=True,
            owner=self.user, reviewer=self.user, policy_revision=self.policy.revision,
            automation=policy(),daily_at=time(8,30))
        self.post("start_drafts","projects",project=self.project.pk,consent="yes",automation_only="yes",
                  consent_token=self.consent(self.project))
        self.assertTrue(AIDraftRule.objects.get().automation_only)
        high=self.match(score="7.5")
        self.match("CVE-2026-80002",score="2.0")
        jobs.scan(route)
        with patch.object(transport,"request",return_value=intel.reply(high.cve_id)) as network:
            call_command("ai_worker",once=True)
            self.assertEqual(network.call_count,1)
        self.assertEqual(ep.runs.get(kind="preview").cve_id,high.cve_id)
        self.assertFalse(Dispatch.objects.exists())

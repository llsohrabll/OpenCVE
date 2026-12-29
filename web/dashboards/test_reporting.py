from datetime import timedelta
from io import BytesIO
from unittest.mock import patch, PropertyMock
from zipfile import ZipFile
from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now
from dashboards import test_automation as fx
from dashboards.ai import analysis, contract, jobs as ai, transport
from dashboards.ai.models import AIRun
from dashboards.models import SelectionPolicy
from dashboards.notify import jobs, providers
from dashboards.notify.models import NoticeRoute, Dispatch
from dashboards.reporting import engine, tracking, queue
from dashboards.reporting.models import DeliveryDay, ReviewAssignment
from projects.models import Project
from users.models import User
from organizations.models import Membership


class Reports(TestCase):
    setUp = fx.AutomationTests.setUp
    target = fx.AutomationTests.target
    route = fx.AutomationTests.route
    post = fx.AutomationTests.post
    process = fx.AutomationTests.process
    create = fx.AutomationTests.create
    score = fx.AutomationTests.score
    params = fx.AutomationTests.params
    run_for = fx.AutomationTests.run_for

    def get(self,**params):
        # Exercise the same two-stage request and worker path used by a browser.
        for _ in range(3):
            response = self.client.get(reverse("reporting"), {"org":self.org.pk,**params})
            if response.status_code != 202:
                return response
            self.assertTrue(queue.run_next())
        self.fail("Report did not complete")

    def second(self):
        other = Project.objects.create(organization=self.org, name="Vendors",
            subscriptions={"vendors":["demo"],"products":[]})
        SelectionPolicy.objects.create(project=other,mode="all",enabled_since=self.policy.enabled_since)
        return other

    def test_overlap_and_drafts(self):
        self.second()
        self.score("7.5")
        with patch.object(providers,"contact") as bot,patch.object(transport,"request") as model:
            r = self.get(filter="overlap")
            self.assertContains(r,"Monitoring report")
            c,t = r.context["counts"], r.context["totals"]
            self.assertEqual((c["matches"],c["distinct"],c["overlap"]),(2,1,1))
            self.assertEqual((t["New"],t["reviews"],t["ready"],t["possible"]),(1,2,0,1))
            self.assertEqual(r.context["page"].paginator.count,2)
            self.assertEqual(t["Shared"],1)
            for view,n in [("new",1),("shared",1),("review",2)]:
                report = self.get(detail="routes",filter=view)
                self.assertEqual(report.context["page"].paginator.count,n)
            self.assertEqual(self.get(detail="routes",scenario="Vendors",filter="new").context["page"].paginator.count,1)
            self.assertFalse(AIRun.objects.exists())
            self.assertFalse(Dispatch.objects.exists())
            bot.assert_not_called()
            model.assert_not_called()

    def test_digest_sizes_and_destinations(self):
        base = dict(route="a",provider="smtp",target="masked",kind="daily",cutoff=now(),digest=True)
        self.assertEqual(engine.batches([base]*21),2)
        for provider in ("telegram","bale"):
            chat = dict(base,provider=provider)
            self.assertEqual(engine.batches([chat]*7),3)
            self.assertEqual(engine.batches([chat,base,dict(chat,target="second")]),3)

    def test_empty_week_and_partial_scope(self):
        report = self.get(period="week",tz="UTC")
        self.assertEqual(report.context["counts"]["distinct"],0)
        self.assertContains(report,"No matching records")
        self.assertEqual(self.get(period="other").status_code,404)
        for fmt in ("pdf","xlsx"):
            params = dict(project=self.project.pk,format=fmt)
            self.assertEqual(self.get(org="other",**params).status_code,404)
            self.assertEqual(self.get(format=fmt).status_code,404)
            self.assertEqual(self.get(period="week",**params).status_code,200)
            with patch("dashboards.reporting.views.get_project_permissions",return_value=set()):
                self.assertEqual(self.get(**params).status_code,404)
        self.assertEqual(self.get(project=[self.project.pk,"missing"]).status_code,404)

    def test_private_export_and_spreadsheet_literals(self):
        c,t = self.target(self.smtp)
        self.route(t)
        self.score("9.8")
        with patch("dashboards.reporting.engine.selection.describe",return_value="=1+1"):
            r = self.get(project=self.project.pk,format="xlsx",mode="saved")
        self.assertIn("no-store",r["Cache-Control"])
        with ZipFile(BytesIO(r.content)) as z:
            xml = b"".join(z.read(n) for n in z.namelist())
            self.assertNotIn(b"<f>",xml)
            self.assertIn(b"=1+1",xml)
            self.assertIn(b"autoFilter",xml)
            for value in (t.address,self.secret,contract.DEFAULT_PROMPT):
                self.assertNotIn(value.encode(),xml)
        self.assertTrue(self.get(project=self.project.pk,format="pdf").content.startswith(b"%PDF-"))

    def test_retry_and_uncertain(self):
        c,t = self.target()
        self.score("9.8")
        jobs.scan(self.route(t))
        self.process(c,error=providers.Problem("Busy",retry=15))
        first = Dispatch.objects.get()
        Dispatch.objects.update(due=now())
        self.process(c,error=providers.Problem("Lost",uncertain=True))
        last = Dispatch.objects.get()
        self.assertEqual(last.message_id,first.message_id)
        self.assertNotEqual(last.batch,first.batch)
        self.assertEqual(tracking.batches([last]),dict(attempts=2, terminal=1))
        res = self.get(mode="saved")
        self.assertEqual(res.context["delivery"]["uncertain"],1)
        self.assertEqual(res.context["tables"]["providers"]["rows"][0][10],0)
        Dispatch.objects.update(finished=now()-timedelta(days=32))
        tracking.archive()
        self.assertTrue(Dispatch.objects.exists())
        Dispatch.objects.update(state="accepted")
        tracking.archive()
        tracking.archive()
        self.assertEqual(DeliveryDay.objects.get().totals["accepted_batches"],1)

    def test_surviving_project_rechecked_before_submission(self):
        c,t = self.target()
        self.score("9.8")
        r = self.route(t)
        other = self.second()
        t.projects.add(other)
        r2 = NoticeRoute.objects.create(project=other, recipient=t, mode="smart", active=True,
            policy_revision=other.selection_policy.revision, owner=self.user,reviewer=self.user,
            automation=fx.policy(),timezone="UTC",daily_at=r.daily_at,starts=r.starts)
        jobs.scan(r)
        jobs.scan(r2)
        t.projects.remove(self.project)
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.get(state="queued").route_id,r2.pk)
        self.process(c).assert_called_once()
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.filter(state="accepted").count(),1)

    def test_backup_grant_and_revision(self):
        c,t = self.target()
        u = User.objects.create(username="backup")
        values = dict(self.params(t),backup=u.pk)
        self.assertNotIn("token",self.post("preview_auto",**values).context)
        m = Membership.objects.create(user=u,organization=self.org,role="owner",date_joined=now())
        preview = self.post("preview_auto",**values)
        self.post("save_auto",**values,preview_token=preview.context["token"],authorize="yes")
        r = NoticeRoute.objects.get()
        self.assertEqual(ReviewAssignment.objects.get().backup,u)
        jobs.eligible(r,u)
        m.delete()
        with self.assertRaises(ai.Canceled):
            jobs.eligible(r,u)
        self.policy.revision += 1
        self.policy.save()
        self.assertEqual(self.get(mode="saved").context["totals"]["possible"],0)

    def test_material_identity(self):
        record = contract.evidence(self.cve)
        def identity(**values):
            return ai.reuse_key(self.project,dict(record,**values))
        with patch("dashboards.selection.rules_for",return_value={"epss":"10"}):
            self.assertEqual(identity(epss={"percent":1}),identity(epss={"percent":8},updated_at="later"))
            self.assertNotEqual(identity(epss={"percent":1}),identity(epss={"percent":10}))
        for data in (dict(kev={"dateAdded":"2026-03-01"}),dict(record_status="withdrawn"),
                     dict(affected=["corrected version"]),dict(cvss={"score":9.2})):
            self.assertNotEqual(identity(),identity(**data))

    def test_rates_require_usage(self):
        run = self.run_for()
        self.assertEqual(self.get().context["cost"],"Unknown")
        run.usage = dict(model="test",calls=[[1000,100],[500,100]])
        run.save()
        self.assertEqual(self.get().context["cost"],"Unknown")
        result = self.client.post(reverse("reporting"),dict(org=self.org.pk,revision=run.endpoint.revision,
            currency="USD",effective=now().date(),input_per_million=2,output_per_million=10))
        self.assertEqual(result.status_code,302)
        report = self.get()
        self.assertEqual(report.context["cost"],"0.005000 USD")
        self.assertEqual(report.context["activity"]["retries"],1)

    def test_measured_editorial_retry(self):
        from types import SimpleNamespace
        good = fx.intel.reply()
        invalid = fx.intel.detailed()
        invalid["analysis_fa"] = ("بررسی " * 121).strip()
        first = fx.intel.reply()
        first["choices"][0]["message"]["content"] = contract.dump(invalid)
        first["usage"] = dict(prompt_tokens=30,completion_tokens=200)
        good["usage"] = dict(prompt_tokens=30,completion_tokens=110)
        endpoint = SimpleNamespace(model=good["model"],response_model="",reasoning_effort="")
        def progress(*args):
            pass
        progress.calls = []
        with patch.object(transport,"request",side_effect=[first,good]) as backend:
            transport.execute(endpoint,contract.DEFAULT_PROMPT,contract.SAMPLE,progress,lambda: None)
        self.assertEqual(progress.calls,[[30,200],[30,110]])
        self.assertTrue(backend.call_args.args[1]["stream"])
        self.assertIn("messages",backend.call_args.args[1])

    def test_public_evidence(self):
        refs = ["https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-1234",
            "https://msrc.microsoft.com.evil.example/update-guide/xyz","https://user@example.com","http://127.0.0.1/"]
        self.assertEqual(list(analysis.official({"references":[{"url":u} for u in refs]})),[("Microsoft",refs[0])])
        data = {"opencve":{"changes":[{"data":[{"type":"cpes","details":{
            "removed":["cpe:2.3:a:vendor:product:1.0"],"added":["cpe:2.3:a:vendor:product:2.0"]}}]}]}}
        with patch.object(type(self.cve),"kb_json",new_callable=PropertyMock,return_value=data):
            source = analysis.enrich(self.cve)
            self.assertTrue(source["evidence"][1]["before"].endswith("1.0"))
            self.assertTrue(source["evidence"][1]["after"].endswith("2.0"))

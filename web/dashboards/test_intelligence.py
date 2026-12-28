import time
from datetime import timedelta
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now

from cves.models import Cve
from dashboards import test_ai as fixtures
from dashboards.ai import analysis, automatic, contract, jobs, transport
from dashboards.ai.models import AIDraftMatch, AIDraftRule, AIRun
from dashboards.models import SelectionPolicy
from dashboards.notify import jobs as mail
from dashboards.notify.models import Channel, Recipient, NoticeRoute, Dispatch
from dashboards.notify.render import previews
from projects.models import Project


def detailed(cid=contract.SAMPLE["cve_id"]):
    data = fixtures.answer(cid)
    data["analysis_fa"] = "وضعیت ثبت رخداد و نسخهٔ نصب‌شده را در فهرست دارایی‌ها بررسی کنید."
    data["evidence_ids"].append({"field": "analysis_fa", "ids": ["S1"]})
    return data


def reply(cid=contract.SAMPLE["cve_id"]):
    doc = fixtures.chat(cid)
    doc["choices"][0]["message"]["content"] = contract.dump(detailed(cid))
    return doc


class IntelligenceTests(TestCase):
    setUp = fixtures.ManagerTests.setUp
    save = fixtures.ManagerTests.save
    post = fixtures.ManagerTests.post

    def prepare(self):
        ep = self.save()
        self.post("sample")
        with patch.object(transport, "request", return_value=reply()):
            jobs.process()
        self.post("enable")
        ep.refresh_from_db()
        self.assertTrue(automatic.sample_passed(ep))
        return ep

    def consent(self, project):
        page = self.client.get(self.url, {"tab": "projects"})
        return next(p.consent for p in page.context["choices"] if p.pk == project.pk)

    def enroll(self, project):
        self.assertEqual(self.post("start_drafts", "projects", project=project.pk, consent="yes",
                                   consent_token=self.consent(project)).status_code, 302)
        return AIDraftRule.objects.get(project=project)

    def match(self, cid="CVE-2026-80001", score="9.8"):
        cve = Cve.objects.create(cve_id=cid, vendors=["demo","demo$PRODUCT$example"],
            title="Example Gateway", description="Availability issue in Example Gateway 2.0.",
            metrics={"cvssV3_1":{"data":{"score":score}}, "epss":{"data":{"score":0.44}}})

        # Scan windows exclude their upper endpoint. Windows can return the
        # exact creation timestamp again even after the insert has completed.
        if now() <= cve.created_at:
            time.sleep(0.02)
        return cve

    def test_explicit_opt_in_and_no_history(self):
        ep = self.prepare()
        self.assertContains(self.client.get(self.url, {"tab":"intelligence"}), "Persian intelligence library")
        with patch.object(transport, "request") as network:
            call_command("ai_worker", once=True)
            self.assertFalse(AIDraftRule.objects.exists())
            self.post("start_drafts", "projects", project=self.project.pk, consent_token=self.consent(self.project))
            self.post("start_drafts", "projects", project=self.project.pk, consent="yes",consent_token="bad")
            self.assertFalse(AIDraftRule.objects.exists())
            self.enroll(self.project)
            call_command("ai_worker", once=True)
            self.assertFalse(AIDraftMatch.objects.exists())
            self.assertEqual(jobs.spent(ep),0)
            network.assert_not_called()

    def test_overlap_streaming_and_delivery_boundary(self):
        ep = self.prepare()
        other = Project.objects.create(organization=self.org, name="Vendors",
                                        subscriptions={"vendors":["demo"], "products":[]})
        SelectionPolicy.objects.create(project=other, mode="all", enabled_since=now())
        self.enroll(other)
        self.enroll(self.project)
        cve = self.match()
        with patch.object(transport, "request", return_value=reply(cve.cve_id)) as network:
            call_command("ai_worker", once=True)
            call_command("ai_worker", once=True)
            self.assertEqual(network.call_count,1)
            request = network.call_args.args[1]
            self.assertTrue(request["stream"])
            self.assertIn("analysis_fa",request["messages"][0]["content"])
            for private in (self.org.name, self.project.name, other.name, fixtures.TOKEN):
                self.assertNotIn(private,request["messages"][1]["content"])
            self.assertIn("Example Gateway",request["messages"][1]["content"])
        self.assertSetEqual(set(ep.runs.filter(kind="preview").values_list("origin",flat=True)),{"automatic","shared"})
        self.assertEqual(jobs.spent(ep),1)
        self.assertFalse(Dispatch.objects.exists())
        for rule in ep.draft_rules.all():
            automatic.discover(rule.pk)
        self.assertFalse(automatic.next_draft())
        page = self.client.get(self.url, {"tab":"intelligence", "cve":cve.cve_id})
        for label in ("Telegram", "Bale", "Email", "44.0%", "بحرانی", "تحلیل فنی", "NVD", "CVE Program"):
            self.assertContains(page,label)
        self.assertNotContains(page,fixtures.TOKEN)
        self.assertContains(self.client.get(reverse("cve", args=[cve.cve_id])),"Persian intelligence")
        cve.description = "Revised."
        cve.save()
        self.assertContains(self.client.get(self.url,{"tab":"intelligence"}),"Evidence changed")
        self.member.role = "member"
        self.member.save()
        self.assertEqual(self.client.get(self.url,{"tab":"intelligence"}).status_code,404)

    def test_paused_and_revoked(self):
        self.settings_data["daily_limit"] = 2
        self.prepare()
        rule = self.enroll(self.project)
        self.match()
        automatic.discover(rule.pk)
        self.assertTrue(automatic.next_draft())
        self.assertEqual(self.post("stop_drafts","projects",project=self.project.pk).status_code,302)
        rule.refresh_from_db()
        self.assertFalse(rule.enabled)
        self.assertEqual(AIRun.objects.get(kind="preview").state,"canceled")
        self.enroll(self.project)
        self.match("CVE-2026-80002")
        automatic.discover(rule.pk)
        self.assertTrue(automatic.next_draft())
        self.member.delete()
        with patch.object(transport,"request") as network:
            jobs.process()
            network.assert_not_called()
        self.assertEqual(AIRun.objects.filter(kind="preview",state="canceled").count(),2)

    def test_policy_change_between_queue_and_call(self):
        self.prepare()
        rule = self.enroll(self.project)
        self.match()
        automatic.discover(rule.pk)
        automatic.next_draft()
        self.project.subscriptions = {"vendors":["demo","extra"], "products":[]}
        self.project.save()
        with patch.object(transport,"request") as network:
            jobs.process()
            network.assert_not_called()
        self.assertEqual(AIRun.objects.get(kind="preview").state,"canceled")
        automatic.discover(rule.pk)
        rule.refresh_from_db()
        self.assertFalse(rule.enabled)

    def test_budget_and_priority(self):
        self.prepare()
        self.enroll(self.project)
        self.match(score="4.0")
        urgent = self.match("CVE-2026-80002")
        with patch.object(transport,"request",return_value=reply(urgent.cve_id)) as network:
            call_command("ai_worker", once=True)
            call_command("ai_worker", once=True)
            self.assertEqual(network.call_count,1)
        self.assertEqual(AIRun.objects.get(kind="preview").cve_id,urgent.cve_id)
        self.assertGreater(AIDraftMatch.objects.get(state="waiting").deferred_until,now())

    def test_incomplete_automatic_output_held(self):
        self.prepare()
        self.enroll(self.project)
        cve = self.match()
        with patch.object(transport,"request",return_value=fixtures.chat(cve.cve_id)):
            call_command("ai_worker", once=True)
        run = AIRun.objects.get(kind="preview")
        self.assertEqual(run.state,"held")
        self.assertFalse(run.draft)
        self.assertFalse(Dispatch.objects.exists())

    def test_version_evidence_and_untrusted_inputs(self):
        cve = self.match()
        cve._mitre_json = {"cveMetadata":{"cveId":cve.cve_id},"containers":{"cna":{
            "affected":[{"vendor":"Example","product":"Gateway","versions":[
                {"version":"1.0","lessThan":"3.1","status":"affected"},
                {"version":"4.0","status":"unaffected"}]}],
            "solutions":[{"lang":"en","value":"Upgrade to 3.2 at https://example.org/patch."}],
            "references":[{"tags":["patch"],"url":"https://example.org/private"}],
            "providerMetadata":{"contact":"person@example.org"},
        }}}
        record = analysis.enrich(cve)
        self.assertIn("1.0 to before 3.1",record["evidence"][1]["excerpt"])
        self.assertNotIn("4.0",record["evidence"][1]["excerpt"])
        self.assertNotIn("example.org",contract.dump(record))
        doc = detailed(cve.cve_id)
        doc["actions_fa"]=["به نسخهٔ 3.2 ارتقا دهید."]
        with self.assertRaises(contract.InvalidOutput):
            contract.validate(contract.dump(doc),record)
        doc["evidence_ids"][3]["ids"] = ["S3"]
        contract.validate(contract.dump(doc),record)
        for wording in ("اجرای کد از راه دور (RCE)", "نسخهٔ 99.3", "پیوند https://invalid.example", "نسخه <script>"):
            with self.assertRaises(contract.InvalidOutput):
                contract.validate(contract.dump(dict(doc,analysis_fa=wording)),record)
        cve._mitre_json["cveMetadata"]["cveId"]="CVE-2026-99999"
        self.assertEqual(len(analysis.enrich(cve)["evidence"]),1)

    def test_analysis_is_private_and_never_part_of_delivery(self):
        data = analysis.enrich(self.cve)
        draft = detailed(self.cve.cve_id)
        bodies = previews(data, draft)
        self.assertIn("nvd.nist.gov",bodies[0][1])
        for _, body in bodies:
            self.assertNotIn(draft["analysis_fa"],body)
            self.assertIn(self.cve.cve_id,body)
        self.client.logout()
        self.assertEqual(self.client.get(self.url,{"tab":"intelligence"}).status_code,302)

    def test_reviewer_receives_one_approved_message(self):
        self.prepare()
        self.enroll(self.project)
        cve = self.match()
        with patch.object(transport, "request", return_value=reply(cve.cve_id)):
            call_command("ai_worker", once=True)
        run = AIRun.objects.get(kind="preview")
        c = Channel.objects.create(organization=self.org, name="Test channel", provider="smtp",
                                   config={"sender":"test@example.org"}, operator=self.user, health="healthy")
        t = Recipient.objects.create(channel=c, address="alerts@example.org", canonical="alerts@example.org",
                                     alias="Test", verified=now(), enabled=True)
        t.projects.add(self.project)
        rule = NoticeRoute.objects.create(project=self.project, mode="review", recipient=t,
                    policy_revision=self.policy.revision, owner=self.user, reviewer=self.user, active=True)
        url = reverse("organization_notifications",args=[self.org.name])
        fields = {"tab":"review", "run":run.pk, "route":rule.pk}
        response = self.client.get(url,fields)
        self.assertContains(response,run.draft["analysis_fa"])
        self.assertFalse(Dispatch.objects.exists())
        request = dict(fields,action="approve",org=self.org.pk,proof=response.context["proof"],version="0")
        self.assertEqual(self.client.post(url,request).status_code,302)
        self.assertEqual(Dispatch.objects.count(),1)
        with patch.object(mail.providers,"contact",return_value=t.address) as send:
            mail.process()
            mail.process()
            send.assert_called_once()
            html = send.call_args.args[2].get_body().get_content()
            self.assertNotIn(run.draft["analysis_fa"],html)
            self.assertIn("nvd.nist.gov",html)
            self.assertIn("کسب‌وکار",html)
        self.assertEqual(Dispatch.objects.get().state,"accepted")

    def test_stale_consent_cannot_resume_generation(self):
        self.prepare()
        token = self.consent(self.project)
        self.enroll(self.project)
        self.post("stop_drafts","projects",project=self.project.pk)
        response = self.post("start_drafts","projects",project=self.project.pk,consent="yes",consent_token=token)
        self.assertContains(response,"project or destination changed")
        self.assertFalse(AIDraftRule.objects.get().enabled)

    def test_pause_on_prompt_change(self):
        ep = self.prepare()
        self.enroll(self.project)
        self.post("prompt","prompt",text=contract.DEFAULT_PROMPT+" change",reason="Test change")
        self.assertFalse(AIDraftRule.objects.get().enabled)
        self.assertContains(self.client.get(self.url,{"tab":"prompt"}),"Recommended Persian")
        self.post("recommended","prompt")
        self.assertEqual(ep.prompts.order_by("-version").first().text,contract.DEFAULT_PROMPT)

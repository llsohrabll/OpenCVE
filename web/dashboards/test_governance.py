import os
import tempfile
from datetime import timedelta
from unittest.mock import patch

from auditlog.models import LogEntry
from django.test import TestCase, Client
from django.urls import reverse
from django.utils.timezone import now

from dashboards import test_automation as fx
from dashboards.governance import audit, recovery
from dashboards.notify import jobs, providers, render
from dashboards.notify.models import Channel, Dispatch
from organizations.models import Organization


class Controls(TestCase):
    target=fx.AutomationTests.target
    route=fx.AutomationTests.route
    post=fx.AutomationTests.post
    process=fx.AutomationTests.process
    create=fx.AutomationTests.create
    score=fx.AutomationTests.score
    run_for=fx.AutomationTests.run_for

    def setUp(self):
        fx.AutomationTests.setUp(self)
        self.logs=reverse("audit_center")
        self.vault=reverse("recovery_center")
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env=patch.dict(os.environ,HEALTH_DIR=directory.name)
        env.start()
        self.addCleanup(env.stop)

    def send(self,action,**kw):
        return self.client.post(self.vault,dict(org=self.org.pk,action=action,confirm="yes",**kw))

    def test_sidebar_and_permissions(self):
        page=self.client.get(self.logs)
        self.assertContains(page,"Activity journal")
        self.assertContains(page,self.vault)
        self.assertContains(page,self.logs)
        self.assertContains(self.client.get(self.vault),"Configuration checks")
        self.assertEqual(self.client.post(self.logs,dict(org="another")).status_code,409)
        self.assertEqual(self.client.post(self.vault,dict(org="another")).status_code,409)
        csrf=Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.post(self.vault,dict(org=self.org.pk)).status_code,403)
        self.assertEqual(csrf.post(self.logs,dict(org=self.org.pk)).status_code,403)
        self.user.is_superuser=False
        self.user.is_staff=False
        self.user.save()
        self.assertEqual(self.client.get(self.vault).status_code,404)
        self.assertNotContains(self.client.get(self.logs),self.vault)
        self.member.role="member"
        self.member.save()
        self.assertEqual(self.client.get(self.logs).status_code,404)
        self.assertEqual(self.client.get(self.vault).status_code,404)

    def test_relay_no_credentials(self):
        page=self.client.get(self.url,dict(add="smtp",relay="1"))
        self.assertContains(page,"Anonymous relay")
        self.assertEqual(page.context["channel_form"].initial["auth"],"relay")
        self.assertEqual(page.context["channel_form"].initial["port"],25)
        body=dict(self.smtp,auth="relay",port=25)
        del body["username"], body["password"]
        channel=self.create(body)
        with patch.object(providers,"PinnedSMTP") as adapter:
            server=adapter.return_value
            server.connect.return_value=(220,b"Hello")
            server.noop.return_value=(250,b"OK")
            providers.contact(channel)
            server.starttls.assert_called_once()
            server.login.assert_not_called()
            server.send_message.assert_not_called()
            msg=render.message(channel,"unit@example.org","unit","test","test")
            providers.contact(channel,"unit@example.org",msg)
            server.login.assert_not_called()
            server.send_message.assert_called_once()
        for change in (dict(username="test"),dict(password=self.secret),dict(security="none")):
            self.post("save_channel",**{**body,"name":"other",**change})
            self.assertEqual(Channel.objects.count(),1)

    def test_audit_search_export_and_separation(self):
        c,t=self.target(self.smtp)
        r=self.route(t)
        self.score("8.5")
        jobs.scan(r)
        run=self.run_for()
        fields=dict(route=r.pk,run=run.pk)
        page=self.client.get(self.url,dict(tab="review",**fields))
        fields.update(proof=page.context["proof"],version="0")
        self.assertEqual(self.post("approve",**fields).status_code,302)
        entry=audit.journal(self.org).filter(additional_data__code="approve").get()
        self.assertEqual(entry.actor_id,self.user.pk)
        self.assertEqual(entry.additional_data["target"],str(run.pk))
        other=Organization.objects.create(name="OtherOrg")
        audit.log(other,self.user,"ai","rollback",other)
        self.assertContains(self.client.get(self.logs,{"group":"review","search":str(run.pk)}),"Draft approved")
        self.assertNotContains(self.client.get(self.logs),"Prompt version restored")
        self.assertEqual(self.client.get(self.logs,{"download":"csv"}).status_code,404)
        self.assertEqual(self.client.get(self.logs,{"org":other.pk,"download":"csv"}).status_code,404)
        response=self.client.get(self.logs,dict(download="csv",org=self.org.pk))
        self.assertEqual(response.status_code,200)
        self.assertIn("no-store",response["Cache-Control"])
        self.assertIn(b"Connection saved",response.content)
        for value in (self.secret,t.address,self.smtp["sender"],self.smtp["host"],run.draft["subject_fa"],str(other.pk)):
            self.assertNotIn(value.encode(),response.content)
        self.assertTrue(audit.journal(self.org).filter(additional_data__code="audit").exists())
        self.assertEqual(audit.csv_value("  =1+1"),"'=1+1")
        self.assertEqual(self.client.get(self.logs,{"start":"oops"}).status_code,400)
        self.assertEqual(self.client.get(self.logs,{"group":"unknown"}).status_code,404)

    def test_pruning_policy_is_scoped(self):
        other=Organization.objects.create(name="OtherOrg")
        old=audit.log(self.org,self.user,"ai","sample")
        fresh=audit.log(self.org,self.user,"ai","save")
        unrelated=audit.log(other,self.user,"ai","save")
        LogEntry.objects.filter(pk__in=[old.pk,unrelated.pk]).update(timestamp=now()-timedelta(days=32))
        self.assertEqual(self.client.post(self.logs,dict(org=self.org.pk,confirm="yes",days=30)).status_code,302)
        self.assertEqual(audit.prune(self.org),1)
        self.assertEqual(audit.retention(self.org),30)
        self.assertEqual(audit.prune(self.org),0)
        self.assertTrue(LogEntry.objects.filter(pk=unrelated.pk).exists())
        self.assertTrue(LogEntry.objects.filter(pk=fresh.pk).exists())

    def test_report_and_ai_audited(self):
        prompt="پیش نویس محرمانه برای آزمون " * 8
        self.client.post(reverse("ai_manager"),dict(org=self.org.pk,revision=0,action="prompt",text=prompt,reason="private reason"))
        from dashboards.reporting.queue import run_next
        params = dict(project=self.project.pk,org=self.org.pk,format="xlsx")
        for _ in range(2):
            self.assertEqual(self.client.get(reverse("reporting"),params).status_code,202)
            self.assertTrue(run_next())
        result=self.client.get(reverse("reporting"),params)
        self.assertEqual(result.status_code,200)
        entries=audit.journal(self.org)
        self.assertTrue(entries.filter(additional_data__code="prompt").exists())
        self.assertTrue(entries.filter(additional_data__code="xlsx").exists())
        resp=self.client.get(self.logs)
        self.assertNotContains(resp,"private reason")
        self.assertNotContains(resp,prompt.strip())

    def test_backup_state_machine(self):
        self.assertEqual(self.send("core").status_code,409)
        recovery.heartbeat("core")
        self.assertEqual(self.send("verify").status_code,409)
        self.assertEqual(self.send("full").status_code,409)
        self.assertEqual(self.send("core").status_code,302)
        self.assertEqual(self.send("core").status_code,409)
        first=recovery.claim(False)
        self.assertEqual(first["mode"],"core")
        self.assertEqual(recovery.claim(False),{})
        recovery.finish(first["job"],True,"complete",5,2048)
        with self.assertRaises(ValueError):
            recovery.finish(first["job"],True,"complete",2,123)
        self.assertEqual(self.send("verify").status_code,302)
        task=recovery.claim(False)
        self.assertEqual(task["source"],first["job"])
        recovery.finish(task["job"],False,"restore",12,0)
        self.assertFalse(self.client.get(self.vault).context["tested"])
        self.send("verify")
        task=recovery.claim(False)
        recovery.finish(task["job"],True,"complete",24,2048)
        page=self.client.get(self.vault)
        self.assertTrue(page.context["tested"])
        self.assertContains(page,"24 seconds")
        self.assertEqual(self.send("core").status_code,302)
        task=recovery.claim(False)
        recovery.finish(task["job"],True,"complete",7,1024)
        self.assertFalse(self.client.get(self.vault).context["tested"])

    def test_cancel_schedule_and_revocation(self):
        recovery.heartbeat("full")
        self.assertEqual(self.send("full").status_code,302)
        row=recovery.latest(self.org)
        self.assertEqual(self.send("cancel",entry=row.pk).status_code,302)
        self.assertEqual(recovery.claim(True),{})
        self.assertEqual(self.send("goals",interval=5,hours=6,minutes=60).status_code,400)
        self.assertEqual(self.send("goals",interval=12,hours=24,minutes=60).status_code,302)
        # A canceled request also counts toward the interval to avoid immediate re-queueing.
        self.assertEqual(recovery.claim(True),{})
        LogEntry.objects.filter(pk=row.pk).update(timestamp=now()-timedelta(hours=13))
        task=recovery.claim(True)
        recovery.finish(task["job"],True,"complete",20,2048)
        self.assertEqual(recovery.claim(True),{})
        self.send("core")
        self.member.delete()
        self.assertEqual(recovery.claim(True),{})
        self.assertEqual(recovery.latest(self.org).additional_data["code"],"cancel")
        self.assertFalse(Dispatch.objects.exists())

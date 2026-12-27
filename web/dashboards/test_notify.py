import json
import os
import re
import smtplib
from datetime import datetime, time, timedelta, timezone
from unittest.mock import patch
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from django.test import Client, TestCase
from django.urls import reverse
from django.utils.timezone import now

from cves.models import Cve
from dashboards.ai import contract
from dashboards.models import AIEndpoint, SelectionPolicy
from dashboards.notify import jobs, providers, render
from dashboards.notify.models import Channel, Recipient, Dispatch, NoticeRoute, NoticeReview
from dashboards.test_ai import answer
from organizations.models import Membership, Organization
from projects.models import Project
from users.models import User


class Notifications(TestCase):
    def setUp(self):
        env = patch.dict(os.environ, NOTIFY_SECRET_KEY=Fernet.generate_key().decode())
        env.start()
        self.addCleanup(env.stop)
        self.user = User.objects.create(username="manager", is_superuser=True, is_staff=True)
        self.org = Organization.objects.create(name="Organization")
        self.member = Membership.objects.create(user=self.user, organization=self.org, role="owner", date_joined=now())
        self.client.force_login(self.user)
        self.url = reverse("organization_notifications", args=[self.org.name])
        self.project = Project.objects.create(organization=self.org, name="Products",
                                               subscriptions={"vendors": ["demo"], "products": []})
        self.policy = SelectionPolicy.objects.create(project=self.project, mode="all", enabled_since=now()-timedelta(days=2))
        self.cve = Cve.objects.create(cve_id="CVE-2025-1234", vendors=["demo", "demo$PRODUCT$example"],
                                     description="Example service", created_at=now()-timedelta(hours=1))
        self.secret = os.urandom(18).hex()
        self.smtp = dict(provider="smtp", name="Relay", host="relay.example.org", ip="10.1.1.4", port=587,
                         security="starttls", auth="password", username="test", password=self.secret,
                         sender="alerts@example.org", display="امنیت", reply_to="desk@example.org")
        self.bot = dict(provider="telegram", name="Chat", token=self.secret)

    def post(self, action, **data):
        return self.client.post(self.url, {"org":self.org.pk, "action":action, **data})

    def create(self, data=None):
        body = data or self.bot
        response = self.post("save_channel", **body)
        self.assertNotContains(response, self.secret, status_code=302)
        c = Channel.objects.get(name=body["name"])
        self.assertEqual(providers.unseal(c), self.secret if body.get("auth") != "relay" else "")
        self.assertNotIn(self.secret, c.credential)
        return c

    def process(self, c, result=None, error=None):
        Channel.objects.filter(pk=c.pk).update(available_at=now())
        with patch.object(providers, "contact", return_value=result, side_effect=error) as call:
            jobs.process()
        c.refresh_from_db()
        return call

    def target(self, data=None):
        c = self.create(data)
        c.health, c.checked = "healthy", now()
        c.save()
        address = "soc@example.org" if c.provider == "smtp" else "-100234567890"
        t = Recipient.objects.create(channel=c, address=address, canonical=address, alias="SOC",
                                     enabled=True, verified=now())
        t.projects.add(self.project)
        return c,t

    def rule(self, t, mode="instant"):
        values = dict(project=self.project.pk, recipient=t.pk, priority="any", timezone="UTC", daily_at="08:30",
                      mode=mode, reviewer=self.user.pk, authorize=True)
        self.assertEqual(self.post("save_rule", **values).status_code, 302)
        r = NoticeRoute.objects.get(mode=mode)
        r.starts = now()-timedelta(days=1)
        r.save()
        return r

    def test_blank_install_and_admin(self):
        with patch.object(providers, "contact") as call:
            jobs.maintain()
            jobs.process()
            for tab in ("channels", "review", "routing", "history"):
                self.assertContains(self.client.get(self.url, {"tab":tab}), "Notifications")
            for provider in ("telegram", "bale", "smtp"):
                self.assertContains(self.client.get(self.url, {"add":provider}), "Save connection")
            self.assertEqual(self.client.get(reverse("notification_admin")).status_code, 302)
            health = self.client.get(reverse("system_health"))
            for name in ("Email · SMTP", "Telegram", "Bale", "Not configured", "Worker online"):
                self.assertContains(health, name)
            call.assert_not_called()
        self.assertFalse(Dispatch.objects.exists())

    def test_scope_and_write_only_fields(self):
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.post(self.url, self.bot).status_code, 403)
        self.assertEqual(self.post("save_channel", org="wrong", **self.bot).status_code, 409)
        self.assertRedirects(self.client.get(self.url.replace("Organization", "Other")),
                             reverse("list_organizations"), fetch_redirect_response=False)
        for override in (dict(host="127.0.0.1"), dict(ip="169.254.169.254"), dict(host="http://bad"),
                         dict(port=22), dict(ca=self.secret), dict(security="off"), dict(display="bad\nheader")):
            response = self.post("save_channel", **{**self.smtp, **override})
            self.assertNotContains(response, self.secret)
        self.assertFalse(Channel.objects.exists())
        c = self.create(self.smtp)
        self.assertNotContains(self.client.get(self.url, {"channel":c.pk,"edit":"1"}), self.secret)
        c.config["host"] = "another.example.org"
        with self.assertRaises(providers.Problem):
            providers.unseal(c)
        self.user.is_superuser = False
        self.user.save()
        self.assertEqual(self.post("check", channel=c.pk, revision=1).status_code,404)
        self.member.role = "member"
        self.member.save()
        self.assertEqual(self.post("save_channel", **self.bot).status_code,404)
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code,302)

    def test_check_verify_enable_and_rotate(self):
        c = self.create()
        fields = dict(channel=c.pk, revision=1)
        self.assertEqual(self.post("check", **fields).status_code,302)
        self.process(c, "@fixture · 123").assert_called_once_with(c)
        self.assertEqual(c.health, "healthy")
        self.assertContains(self.client.get(reverse("system_health")), "Available")
        self.assertEqual(self.post("save_recipient", **fields, alias="SOC", address="@monitor",
                                   projects=[self.project.pk]).status_code,302)
        t = Recipient.objects.get()
        args = dict(**fields, target=t.pk, target_revision=1)
        self.assertContains(self.client.get(self.url, {"channel":c.pk}), "Send verification code")
        self.post("enable", **args)
        self.post("verify", **args)
        self.assertFalse(Dispatch.objects.filter(kind="verify").exists())
        self.assertEqual(self.post("verify", **args, confirm_target="yes").status_code,302)
        call = self.process(c, "-123")
        code = re.search(r"\d{6}", call.call_args.args[2])[0]
        self.assertNotIn(code, str(list(Dispatch.objects.values("note"))))
        self.post("confirm", **args, code="invalid")
        t.refresh_from_db()
        self.assertEqual(t.failures, 1)
        self.post("confirm", **args, code=code)
        self.post("enable", **args)
        t.refresh_from_db()
        self.assertTrue(t.verified and t.enabled)
        self.assertEqual(t.canonical, "-123")
        self.assertContains(self.client.get(self.url, {"tab":"history"}), "Accepted")
        self.assertEqual(self.post("save_channel", **fields, **self.bot).status_code,302)
        t.refresh_from_db()
        self.assertFalse(t.enabled or t.verified)
        self.assertContains(self.post("check", **fields), "Settings changed")

    def test_daily_and_quiet_hours(self):
        c,t = self.target()
        r = self.rule(t, "daily")
        r.quiet_start, r.quiet_end = time(22), time(9)
        start = datetime(2026,1,1,23,tzinfo=timezone.utc)
        self.assertEqual(jobs.schedule(r,start,True), datetime(2026,1,2,9,tzinfo=timezone.utc))
        self.assertTrue(jobs.priority("urgent", {"kev":{"dateAdded":"2025-01-02"}}))
        self.assertFalse(jobs.priority("critical", {"cvss":{"score":"8.9"}}))
        self.assertTrue(jobs.priority("urgent", {"cvss":{"score":"9.0"}}))
        self.assertContains(self.client.get(self.url, {"tab":"routing","edit":r.pk}), "Edit rule")

    def test_scan_dispatch_and_optout(self):
        c,t = self.target(self.smtp)
        r = self.rule(t)
        jobs.scan(r)
        jobs.scan(r)
        job = Dispatch.objects.get()
        message = self.process(c,t.address).call_args.args[2]
        self.assertEqual(message["To"],t.address)
        self.assertIn('dir="rtl"',message.get_body().get_content())
        self.assertIn(self.cve.cve_id,message.get_body(preferencelist=("plain",)).get_content())
        job.refresh_from_db()
        self.assertEqual(job.state,"accepted")
        link = urlsplit(render.unsubscribe_link(t)).path
        self.assertEqual(self.client.get(link).status_code,200)
        self.assertFalse(jobs.suppressed(t))
        self.assertEqual(self.client.post(link).status_code,200)
        self.assertTrue(jobs.suppressed(t))
        with self.assertRaises(jobs.Canceled):
            jobs.eligible(r)

    def test_review_and_change_control(self):
        c,t = self.target()
        r = self.rule(t, "review")
        ep = AIEndpoint.objects.create(organization=self.org, model="test", name="fixture")
        source = contract.evidence(self.cve)
        run = ep.runs.create(actor=self.user, kind="preview", state="ok", project=self.project,
            revision=ep.revision, policy_revision=self.policy.revision, prompt_version=ep.prompt_version,
            cve_id=self.cve.cve_id, evidence_hash=contract.digest(source), draft=answer(self.cve.cve_id))
        fields = dict(route=r.pk, run=run.pk)
        response = self.client.get(self.url, dict(tab="review",**fields))
        self.assertContains(response,"Approve and queue")
        args = dict(**fields,proof=response.context["proof"],version="0")
        self.assertEqual(self.post("reject", **args, reason="Review wording").status_code,302)
        self.post("approve",**args)
        self.assertFalse(Dispatch.objects.exists())
        args["version"]="1"
        content = {k:run.draft[k] for k in contract.FIELDS}
        content.update(chat_fa="بررسی مجدد", actions_fa=run.draft["actions_fa"][0])
        self.assertEqual(self.post("edit",**args,**content,reason="Clarity").status_code,302)
        args.update(version="2",proof=jobs.proof(r,run,NoticeReview.objects.get(version=2).content))
        self.assertEqual(self.post("approve",**args).status_code,302)
        self.assertEqual(NoticeReview.objects.count(),3)
        self.assertEqual(Dispatch.objects.count(),1)
        self.policy.revision += 1
        self.policy.save()
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.get().state,"canceled")

    def test_retry_only_known_temporary_failure(self):
        c,t = self.target()
        r = self.rule(t)
        jobs.scan(r)
        self.process(c,error=providers.Problem("Busy",retry=90))
        job = Dispatch.objects.get()
        self.assertEqual(job.state,"queued")
        self.assertGreater(job.due,now()+timedelta(seconds=80))
        Dispatch.objects.update(due=now())
        self.process(c,error=providers.Problem("Timeout",uncertain=True))
        job.refresh_from_db()
        self.assertEqual(job.state,"uncertain")
        self.post("retry",job=job.pk)
        self.process(c).assert_not_called()
        self.post("resolve",job=job.pk,outcome="not_received")
        self.assertEqual(self.post("retry",job=job.pk).status_code,302)
        self.process(c,t.address).assert_called_once()
        self.assertEqual(Dispatch.objects.get().state,"accepted")

    def test_smtp_check_and_relay(self):
        for i,body in enumerate([self.smtp,dict(self.smtp, name="Internal", auth="relay",username="",password="",security="implicit",port=465)]):
            c = self.create(body)
            with patch.object(providers, "PinnedSMTP") as factory:
                server = factory.return_value
                server.connect.return_value = (220,b"OK")
                server.noop.return_value = (250,b"OK")
                providers.contact(c)
                server.send_message.assert_not_called()
                self.assertEqual(server.ip,"10.1.1.4")
                if i == 0:
                    server.starttls.assert_called_once()
                    server.login.assert_called_once_with("test",self.secret)
                    server.login.side_effect = smtplib.SMTPAuthenticationError(535,self.secret.encode())
                    with self.assertRaises(providers.Problem) as failure:
                        providers.contact(c)
                    self.assertTrue(failure.exception.blocked)
                    self.assertNotIn(self.secret,str(failure.exception))
                else:
                    self.assertTrue(server.implicit)
                    server.login.assert_not_called()
                    msg = render.message(c,"test@example.org","test","test","test")
                    providers.contact(c,"test@example.org",msg)
                    server.send_message.assert_called_once_with(msg,from_addr=body["sender"],to_addrs=["test@example.org"])

    def test_bot_protocol_no_redirect_no_token_echo(self):
        for kind, host in providers.HOSTS.items():
            c = self.create(dict(self.bot,name=kind,provider=kind))
            with patch.object(providers, "resolve",return_value="1.1.1.1") as dns, patch.object(
                    providers, "tls_context"), patch.object(providers.socket,"create_connection"), patch.object(
                    providers.http.client,"HTTPSConnection") as factory:
                conn=factory.return_value
                response=conn.getresponse.return_value.__enter__.return_value
                response.status=200
                response.read.return_value=json.dumps({"ok":True,"result":{"id":125,"is_bot":True,"username":"bot"}}).encode()
                self.assertEqual(providers.contact(c),"@bot · 125")
                dns.assert_called_with(host,443)
                self.assertTrue(conn.request.call_args.args[1].endswith("/getMe"))
                response.read.return_value=json.dumps({"ok":True,"result":{"message_id":5,"chat":{"id":-156}}}).encode()
                self.assertEqual(providers.contact(c,"-156","سلام"),"-156")
                self.assertTrue(conn.request.call_args.args[1].endswith("/sendMessage"))
                self.assertEqual(json.loads(conn.request.call_args.args[2]),dict(text="سلام",chat_id="-156"))
                with self.assertRaises(providers.Problem) as failure:
                    providers.contact(c,"-998","سلام")
                self.assertTrue(failure.exception.uncertain)
                response.status=302
                with self.assertRaises(providers.Problem) as failure:
                    providers.contact(c)
                self.assertNotIn(self.secret,str(failure.exception))

    def test_withdrawal_lost_tags_no_new_audience(self):
        c,t = self.target()
        r = self.rule(t)
        jobs.scan(r)
        self.process(c,t.address)
        self.cve.description = "** REJECT ** record withdrawn"
        self.cve.vendors = []
        self.cve.save()
        jobs.scan(r)
        jobs.scan(r)
        job = Dispatch.objects.get(kind="correction")
        self.assertIn("اصلاحیه", render.build(t, [jobs.inspect(job)]))
        self.project.subscriptions = {"vendors":[],"products":[]}
        self.project.save()
        self.process(c).assert_not_called()
        job.refresh_from_db()
        self.assertEqual(job.state,"canceled")

    def test_health_probe_schedule_and_staleness(self):
        c = self.create()
        c.checked, c.next_check, c.health = now()-timedelta(hours=1), now(), "healthy"
        c.save()
        self.assertContains(self.client.get(reverse("system_health")), "Stale")
        jobs.maintain()
        self.process(c,error=providers.Problem("Certificate verification failed.")).assert_called_once_with(c)
        health = self.client.get(reverse("system_health"))
        self.assertContains(health, "Unavailable")
        self.assertContains(health, "Certificate verification failed.")
        self.assertNotContains(health, self.secret)
        self.assertGreater(c.next_check, now()+timedelta(minutes=14))
        jobs.maintain()
        self.assertEqual(Dispatch.objects.count(), 1)

    def test_independent_channels_and_holds(self):
        c,t = self.target()
        other,second = self.target(dict(self.bot, provider="bale", name="Bale"))
        self.rule(t)
        another = self.rule(second, "daily")
        jobs.maintain()
        self.assertEqual(Dispatch.objects.count(), 2)
        self.process(c,t.address).assert_called_once()
        self.post("pause_rule",route=another.pk,revision=1)
        self.assertEqual(Dispatch.objects.get(channel=other).state,"held")
        self.post("resume_rule",route=another.pk,revision=1,backlog="resume")
        Dispatch.objects.filter(channel=other).update(due=now())
        self.process(other,error=providers.Problem("Bot token rejected",blocked=True))
        self.assertTrue(other.paused)
        self.assertEqual(Dispatch.objects.get(channel=c).state,"accepted")
        self.assertEqual(Dispatch.objects.get(channel=other).state,"failed")
        self.process(c).assert_not_called()

    def test_paused_destination_and_expired_code(self):
        c,t = self.target()
        t.enabled, t.verified, t.expires = False,None,now()+timedelta(seconds=10)
        t.challenge = jobs.challenge_hash(t,"111111")
        t.save()
        for _ in range(5):
            self.assertFalse(jobs.confirm(t,"222222"))
        with self.assertRaises(jobs.Canceled):
            jobs.confirm(t,"111111")
        t.failures, t.challenge, t.expires = 0,jobs.challenge_hash(t,"111111"),now()-timedelta(minutes=1)
        with self.assertRaises(jobs.Canceled):
            jobs.confirm(t,"111111")
        jobs.check_job(c,self.user,t)
        self.post("pause_channel",channel=c.pk,revision=1)
        self.post("resume_channel",channel=c.pk,revision=1,backlog="resume")
        self.assertEqual(Dispatch.objects.get().state,"canceled")
        self.process(c).assert_not_called()

    def test_delayed_delivery_revoked_and_stale(self):
        c,t = self.target()
        r = self.rule(t)
        jobs.scan(r)
        self.member.delete()
        self.process(c).assert_not_called()
        self.assertEqual(Dispatch.objects.get().state,"canceled")
        self.assertFalse(jobs.manage(self.user,self.project))

    def test_matching_alerts_only_once(self):
        c,t = self.target()
        r = self.rule(t)
        jobs.scan(r)
        self.process(c,t.address)
        self.cve.save()
        jobs.scan(r)
        self.assertEqual(Dispatch.objects.count(),1)
        self.assertNotIn(self.org.name,render.build(t, [(contract.evidence(self.cve),None)]))

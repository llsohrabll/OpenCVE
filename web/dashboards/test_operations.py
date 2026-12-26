"""Run with manage.py test dashboards.test_operations against disposable PostgreSQL."""
import json
from datetime import timedelta
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.utils.timezone import now

from cves.models import Cve
from dashboards import inventory, public_overview
from dashboards.evidence import evaluate, within
from dashboards.operations import Asset, ImportBatch, Finding, RuleSet
from dashboards.triage import escalate, refresh
from organizations.models import Membership, Organization
from projects.models import CveTracker, Project, ProjectMembership
from users.models import User

PAIR="demo$PRODUCT$server"
DATA=dict(vendor="demo",product="server",version="2.1",exposure="internet-facing",importance="critical")
NVD=[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:demo:server:*:*:*:*:*:*:*:*",
       "vulnerable":True,"versionStartIncluding":"2.1","versionEndExcluding":"2.2"}]}]}]


class Operations(TestCase):
    def setUp(self):
        public_overview._recent=None
        self.org=Organization.objects.create(name="Primary")
        self.user=User.objects.create(username="operator",is_staff=True,is_superuser=True)
        self.client.force_login(self.user)
        self.project=Project.objects.create(organization=self.org,name="Vendors",
                                            subscriptions={"vendors":["demo","other"],"products":[]})
        Membership.objects.create(user=self.user,organization=self.org,role="owner",date_joined=now())
        self.when=now()-timedelta(hours=1)
        self.cve=Cve.objects.create(cve_id="CVE-2021-9999",vendors=["demo",PAIR],created_at=self.when,
                                    metrics={"cvssV3_1":{"data":{"score":9.2,"vector":"CVSS:3.1/AV:N/PR:L"}},
                                             "epss":{"data":{"score":0.55}}})

    def test_scoring_and_dates(self):
        for i,metrics in enumerate([{"cvssV4_0":{"data":{"score":7}}},{"cvssV3_0":{"data":{"score":0}}},
                                    {"cvssV3_1":{"data":{"score":"NaN"}}}]):
            Cve.objects.create(cve_id=f"CVE-2022-765{i}",created_at=self.when,vendors=["demo",PAIR],metrics=metrics)
        Cve.objects.create(cve_id="CVE-2010-1010",created_at=self.when-timedelta(days=2000),vendors=["demo",PAIR],
                           metrics={"kev":{"data":{"dateAdded":self.when.isoformat()}}})
        public=self.client.get("/overview/?period=7d")
        company=self.client.get("/company/?days=7")
        self.assertEqual(public.status_code,200)
        self.assertEqual(company.status_code,200)
        left={r["row"].cid:(r["row"].version,r["severity"]) for r in public.context["records"]}
        right={r["cve_id"]:(r["score"].split("v")[-1],r["severity"]) for r in company.context["records"]}
        self.assertEqual(left,right)
        self.assertEqual(len(left),4)
        for response in (public,company):
            stats=response.context["stats"]
            self.assertEqual(stats["added"],1)
            prefix="/company/" if response is company else ""
            for url,expected in [(stats["added_url"],1),(stats["points"][0]["url"],1),
                                 (stats["trends"][0]["url"],4),(stats["heatmap"][0][1][0]["url"],1)]:
                detail=self.client.get(prefix+url)
                self.assertEqual(int(detail.context["record_count"]),expected)
                if url==stats["added_url"]:
                    self.assertContains(detail,"CVE-2010-1010")
        for path in ("/company/","/overview/"):
            filtered=self.client.get(path+"?av=N&pr=L")
            self.assertEqual(int(filtered.context["record_count"]),1)
            self.assertEqual(int(self.client.get(path+"?av=%3F").context["record_count"]),3)
        for path in ("/company/kev/","/company/compare/"):
            self.assertEqual(self.client.get(path).status_code,200)

    def test_lower_probability_bins(self):
        for i,probability in enumerate([0,0.0001,0.001,0.005,0.01,0.02,0.05,0.1,0.25,1]):
            Cve.objects.create(cve_id=f"CVE-2022-987{i}",created_at=self.when,vendors=["demo",PAIR],
                metrics={"cvssV3_1":{"data":{"score":8.0}},"epss":{"data":{"score":probability}}})
        public=self.client.get("/overview/").context["stats"]["points"]
        company=self.client.get("/company/").context["stats"]["points"]
        self.assertEqual(len(public),11)
        self.assertEqual([r["label"] for r in public],[r["label"] for r in company])

    def test_scale_and_pagination(self):
        Cve.objects.bulk_create((Cve(cve_id=f"CVE-2025-{100000+i}",created_at=self.when,
            vendors=["demo",PAIR]) for i in range(20001)),batch_size=2000)
        response=self.client.get("/company/?days=7&chart=vendors&key=demo&page=1001")
        self.assertEqual(response.context["total"],20002)
        self.assertEqual(response.context["record_count"],20002)
        self.assertEqual(len(response.context["records"]),2)
        self.assertEqual(response.context["stats"]["trends"][0]["count"],20002)

    def test_rules_and_access(self):
        data=dict(vendor="demo",product="server",group="ai")
        preview=self.client.post("/admin/classification/",data)
        self.assertFalse(RuleSet.objects.exists())
        self.client.post("/admin/classification/",{"token":preview.context["token"]})
        self.assertEqual(int(self.client.get("/overview/?scope=ai").context["record_count"]),1)
        self.client.logout()
        for path in ["/inventory/","/attention/","/admin/classification/"]:
            self.assertEqual(self.client.get(path).status_code,302)

    def test_preview_undo(self):
        csv=b"asset_id,vendor,product,version,environment,exposure,owner\nA,demo,server,2.1,prod,internal,Web\nB,x,y,1,p,internal,Z\nB,x,y,2,p,internal,X\n"
        resp=self.client.post("/inventory/",dict(file=SimpleUploadedFile("test.csv",csv),
                              project=str(self.project.pk),org=str(self.org.pk)))
        self.assertEqual(resp.status_code,302)
        b=ImportBatch.objects.get()
        self.assertFalse(Asset.objects.exists())
        self.assertEqual(len(b.errors),2)
        self.assertContains(self.client.get(resp.url),"Preview import")
        for step in ("apply","undo"):
            result=self.client.post(resp.url,dict(org=str(self.org.pk),action=step))
            self.assertEqual(result.status_code,302)
            self.assertEqual(Asset.objects.get().active,step=="apply")
        self.assertEqual(self.client.get("/inventory/").status_code,200)
        self.assertEqual(self.client.get("/attention/").status_code,200)

    def test_versions_and_sbom(self):
        self.assertTrue(within("2.1","*",{">=":"2.1","<":"2.2"}))
        self.assertFalse(within("2.2","*",{">=":"2.1","<":"2.2"}))
        self.assertTrue(within("2.2","*",{">":"2.1","<=":"2.2"}))
        self.assertIsNone(within("2.1-deb","*",{"<":"2.2"}))
        self.assertEqual(evaluate(DATA,NVD,{})["result"],"confirmed")
        self.assertEqual(evaluate(dict(DATA,version="2.2"),NVD,{})["result"],"unaffected")
        self.assertEqual(evaluate(dict(DATA,platform="Ubuntu"),NVD,{})["result"],"review")
        self.assertEqual(evaluate(DATA,[],{})["result"],"unknown")
        for data in ({"bomFormat":"CycloneDX","components":[dict(name="server",group="demo",version="2.1")]},
                     {"spdxVersion":"SPDX-2.3","packages":[dict(name="server",supplier="Organization: demo",versionInfo="2.1")]}):
            _,rows=inventory.parse_upload(SimpleUploadedFile("bom.json",json.dumps(data).encode()),
                 dict(prefix="system",owner="team",exposure="internal",environment="prod"))
            code,fields=inventory.clean(rows[0])
            self.assertTrue(code.startswith("system-"))
            self.assertEqual(fields["vendor"],"demo")

    def test_lifecycle_and_boundaries(self):
        Project.objects.create(organization=self.org,name="Products",subscriptions={"products":[PAIR]})
        asset=Asset.objects.create(organization=self.org,project=self.project,code="A",data=DATA)
        with patch.object(Cve,"nvd_json",{"configurations":NVD}),patch.object(Cve,"mitre_json",{}):
            refresh(asset)
            asset.refresh_from_db()
            refresh(asset)
        f=Finding.objects.get()
        url=f"/attention/{f.pk}/"
        self.assertEqual(f.certainty,"confirmed")
        self.assertContains(self.client.get("/attention/"),self.cve.cve_id)
        self.assertEqual(self.client.get("/attention/?tab=alerts").context["digests"][0]["n"],1)
        self.assertContains(self.client.get(url),"Products")
        f.due=now().date()-timedelta(days=1)
        f.save()
        escalate()
        escalate()
        self.assertEqual(f.events.filter(action="Deadline missed").count(),1)
        f.refresh_from_db()
        form=dict(org=str(self.org.pk),action="update",decision="confirmed",note="Reviewed vendor build",
                  revision=f.updated_at.isoformat(),due=f.due.isoformat(),owner=str(self.user.pk),
                  comment="yes",sync="yes",status="resolved")
        saved=self.project.subscriptions
        self.project.subscriptions={"vendors":[],"products":[]}
        self.project.save()
        self.assertNotContains(self.client.get(url),'name="sync"')
        self.assertContains(self.client.post(url,form),"outside the project subscriptions")
        self.assertFalse(CveTracker.objects.exists())
        self.project.subscriptions=saved
        self.project.save()
        self.assertEqual(self.client.post(url,form).status_code,302)
        f.refresh_from_db()
        self.assertIsNotNone(f.resolved)
        self.assertEqual(CveTracker.objects.get().status,"resolved")
        self.assertContains(self.client.post(url,form),"updated this review")
        form.update(action="reopen",revision=f.updated_at.isoformat())
        self.assertEqual(self.client.post(url,form).status_code,302)
        f.refresh_from_db()
        self.assertIsNone(f.resolved)
        self.assertEqual(f.events.filter(action="Reopened").count(),1)
        form.update(action="update",status="risk_accepted",review=(now().date()+timedelta(days=2)).isoformat(),
                    revision=f.updated_at.isoformat())
        self.assertEqual(self.client.post(url,form).status_code,302)
        self.assertEqual(self.client.get("/attention/").context["digests"][0]["exceptions"],1)
        f.refresh_from_db()
        f.review_on=now().date()
        f.save()
        escalate()
        f.refresh_from_db()
        self.assertEqual(f.status,"pending_review")
        self.assertEqual(f.events.filter(action="Exception expired").count(),1)
        user=User.objects.create(username="viewer")
        member=Membership.objects.create(organization=self.org,user=user,date_joined=now())
        self.client.force_login(user)
        self.assertEqual(self.client.get(url).status_code,404)
        ProjectMembership.objects.create(project=self.project,membership=member,role="viewer")
        self.assertNotContains(self.client.get(url),"Products")
        self.assertEqual(self.client.post(url,form).status_code,404)
        self.assertEqual(self.client.get("/admin/classification/").status_code,404)
        outsider=User.objects.create(username="outside")
        Membership.objects.create(user=outsider,organization=Organization.objects.create(name="Other"),
                                  role="owner",date_joined=now())
        self.client.force_login(outsider)
        self.assertEqual(self.client.get(url).status_code,404)
        self.assertEqual(self.client.get("/attention/?asset=A").status_code,404)
        self.assertEqual(self.client.post(url,form).status_code,409)

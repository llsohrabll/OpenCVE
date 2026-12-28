import json
from uuid import UUID
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from organizations.models import Organization
from dashboards.governance.recovery import heartbeat, claim, finish, enqueue, step


class Command(BaseCommand):
    help = "Restricted status bridge for the external backup host."

    def add_arguments(self, parser):
        parser.add_argument("operation", choices=("claim","finish"))
        parser.add_argument("--full",action="store_true")
        parser.add_argument("--org")
        parser.add_argument("--manual",choices=("core","verify","full"))
        parser.add_argument("--job",type=UUID)
        parser.add_argument("--ok",action="store_true")
        parser.add_argument("--stage",default="preflight")
        parser.add_argument("--seconds",type=int,default=0)
        parser.add_argument("--size",type=int,default=0)

    def handle(self,*args,**opt):
        if opt["operation"]=="claim":
            if not heartbeat("full" if opt["full"] else "core")[0]:
                raise CommandError("No health history volume.")
            if opt["manual"]:
                if not opt["org"] or opt["manual"]=="full" and not opt["full"]:
                    raise CommandError("Missing organization or disabled profile")
                with transaction.atomic():
                    org=Organization.objects.select_for_update().get(name=opt["org"])
                    row=enqueue(org,None,opt["manual"])
                    step(org,row,"running")
                    d=row.additional_data
                    return json.dumps({"job":d["target"],"mode":d["mode"],"source":d.get("source")})
            return json.dumps(claim(opt["full"]))
        if not opt["job"]:
            raise CommandError("Missing job ID.")
        finish(str(opt["job"]),opt["ok"],opt["stage"],opt["seconds"],opt["size"])

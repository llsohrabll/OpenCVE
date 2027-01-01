import uuid
from urllib.parse import urlencode

from django import forms
from django.contrib import messages
from django.core import signing
from django.db import transaction
from django.db.models import F, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.timezone import now
from django.views.decorators.debug import sensitive_post_parameters

from dashboards.selection_views import authorized, decorate, sync_time
from dashboards.remediation import briefing
from dashboards.workspace import private
from dashboards.governance.audit import log as journal
from organizations.models import Organization
from . import analysis, automatic, contract, jobs, transport
from .models import AIEndpoint, AIRun
from .streaming import MAX_SECONDS

TABS = {"connection": "Connection", "projects": "Projects", "prompt": "Prompt & preview", "intelligence": "Persian intelligence", "activity": "Activity"}
Kind = AIRun.Kind
State = AIRun.State


class EndpointForm(forms.ModelForm):
    token = forms.CharField(widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
                            required=False, strip=False, max_length=2048)

    class Meta:
        model = AIEndpoint
        fields = ["name", "domain", "ip", "port", "path", "model", "response_model", "reasoning_effort", "seconds", "daily_limit"]
        widgets = {
            "ip": forms.TextInput(attrs={"placeholder": "IPv4 or IPv6"}),
            "domain": forms.TextInput(attrs={"placeholder": "model.example.org"}),
            "model": forms.TextInput(attrs={"placeholder": "Exact model ID"}),
            "response_model": forms.TextInput(attrs={"placeholder": "Same as request"}),
            "seconds": forms.NumberInput(attrs={"min": 5, "max": MAX_SECONDS}),
            "daily_limit": forms.NumberInput(attrs={"min": 1, "max": 500}),
        }

    def clean_domain(self):
        domain = self.cleaned_data["domain"].lower()
        if domain and not transport.DNS.fullmatch(domain):
            raise forms.ValidationError("Enter a DNS name without a URL, port or path.")
        return domain

    def clean_path(self):
        path = self.cleaned_data["path"].rstrip("/").removesuffix("/chat/completions")
        if not transport.PATH.fullmatch(path) or path.endswith(("/chat/completions", "/models")):
            raise forms.ValidationError("Use an API base path such as /v1.")
        return path

    def clean(self):
        data = super().clean()
        if not data.get("ip") and not data.get("domain"):
            self.add_error("domain", "Enter an IP address, a domain, or both.")
        if data.get("ip"):
            try:
                transport.safe_ip(data["ip"])
            except transport.Failure as exc:
                self.add_error("ip", str(exc))
        for field, low, high in (("seconds", 5, MAX_SECONDS), ("daily_limit", 1, 500), ("port", 1, 65535)):
            if field in data and not low <= data[field] <= high:
                self.add_error(field, f"Choose a value from {low} to {high}.")
        for field in ("model", "response_model"):
            if (field == "model" or data.get(field)) and not transport.MODEL.fullmatch(data.get(field, "")):
                self.add_error(field, "Use an exact model ID without spaces.")
        return data


def go(tab, **params):
    return redirect(reverse("ai_manager") + "?" + urlencode({"tab": tab, **params}))


def proof(request, ep, project, data):
    return [str(request.user.pk), str(ep.organization_id), str(project.pk), project.selection_policy.revision,
            data["cve_id"], contract.digest(data), transport.signature(ep)]


def seed_prompt(ep, author):
    ep.prompts.create(version=1, author=author, reason="Initial Persian email contract",
                      text=contract.DEFAULT_PROMPT)


def save_connection(request, ep, org):
    new = ep is None
    ep = ep or AIEndpoint(organization=org)
    previous = transport.destination(ep)
    form = EndpointForm(request.POST, instance=ep)
    if not form.is_valid():
        return form
    if not new:
        automatic.stop_all(ep)
    token = form.cleaned_data["token"]
    if previous != transport.destination(ep):
        ep.credential = ep.pending = ""
        ep.rotated_at = None
    if token:
        transport.approved(ep)
        ep.pending = transport.encrypt(ep, token)
    ep.verified = ""
    ep.enabled = False
    ep.revision += int(not new)
    ep.save()
    if new:
        seed_prompt(ep, request.user)
    jobs.event(ep, request.user, "Connection saved. Replacement staged." if token else "Connection saved.")
    messages.success(request, "Saved. Run the synthetic sample before enabling private previews.")
    return None


def mutate(request, ctx, ep, action):
    user, data = request.user, request.POST
    if action == "save":
        form = save_connection(request, ep, ctx["org"])
        if form:
            ctx["form"] = form
            return
        return go("connection")
    if not ep and action == "prompt":
        # A prompt may be edited before the operator grants network access.
        ep = AIEndpoint.objects.create(organization=ctx["org"], name="", model="")
        seed_prompt(ep, user)
    if not ep:
        raise jobs.Canceled("Save a connection first.")
    if action in ("start_drafts", "stop_drafts"):
        try:
            pk = uuid.UUID(data.get("project", ""))
        except ValueError:
            raise Http404
        project = get_object_or_404(authorized(request, ctx["org"]), pk=pk)
        if action == "stop_drafts":
            rule = get_object_or_404(ep.draft_rules.select_for_update(), project=project, enabled=True)
            automatic.stop(rule, "Paused by administrator. Starting again only includes new events.")
            jobs.event(ep, user, "Project drafting paused.")
        else:
            if data.get("consent") != "yes":
                raise jobs.Canceled("Confirm automatic submission of new public records.")
            try:
                signature = signing.loads(data.get("consent_token", ""), salt="drafts.start", max_age=900)
            except signing.BadSignature:
                raise jobs.Canceled("Confirmation expired. Reload Projects and review the rule again.") from None
            automatic.enable(ep, project, user, signature, automation_only=data.get("automation_only") == "yes")
            jobs.event(ep, user, "Automatic Persian drafts enabled for a project.")
        messages.success(request, "Automatic drafts enabled for new events." if action == "start_drafts"
                         else "Automatic drafts paused. Pending generation stopped.")
        return go("projects")
    if action in ("revoke", "discard", "pause", "enable"):
        if action == "enable":
            if not jobs.ready(ep):
                raise jobs.Canceled("Run a successful sample on these settings first.")
            ep.enabled = True
            ep.save()
            note = "Private previews enabled."
        elif action == "pause":
            automatic.stop_all(ep)
            ep.enabled = False
            ep.save()
            note = "Private previews paused."
        else:
            ep.pending = ""
            if action == "revoke":
                ep.credential = ""
                ep.rotated_at = None
            jobs.invalidate(ep)
            note = "Local credentials revoked." if action == "revoke" else "Pending replacement removed."
        jobs.event(ep, user, note)
        messages.success(request, note)
        return go("connection")
    if action in ("prompt", "rollback", "recommended"):
        reason = data.get("reason", "").strip()
        text = data.get("text", "").replace("\r\n", "\n").strip()
        if action == "recommended":
            text = contract.DEFAULT_PROMPT
            reason = "Adopt Persian intelligence template"
        if action == "rollback":
            try:
                restore = uuid.UUID(data.get("restore", ""))
            except ValueError:
                raise Http404
            text = get_object_or_404(ep.prompts, pk=restore).text
        if not 100 <= len(text) <= 12000 or not 1 <= len(reason) <= 240 or "\x00" in text + reason:
            raise jobs.Canceled("Enter a change reason and a prompt of 100 to 12,000 characters.")
        ep.prompt_version += 1
        ep.prompts.create(version=ep.prompt_version, text=text, author=user, reason=reason)
        jobs.invalidate(ep)
        jobs.event(ep, user, "Prompt restored as a new version." if action == "rollback" else "Prompt updated.")
        messages.success(request, f"Prompt v{ep.prompt_version} saved. Run a sample to verify it.")
        return go("prompt")
    if action in ("check", "sample"):
        run = jobs.enqueue(ep, user, action)
        return go("connection", run=run.pk)
    if action in ("inspect", "preview"):
        project, record = jobs.public_record(user, ep, data.get("project"), data.get("cve", "").strip().upper())
        expected = proof(request, ep, project, record)
        if action == "inspect":
            ctx.update(inspect_record=record, outbound=contract.dump(record), chosen=project,
                       approval=signing.dumps(expected, salt="ai.preview"))
            return
        try:
            if signing.loads(data.get("approval", ""), salt="ai.preview", max_age=600) != expected:
                raise signing.BadSignature()
        except signing.BadSignature:
            raise jobs.Canceled("The evidence or settings changed. Inspect the record again.") from None
        run = jobs.enqueue(ep, user, Kind.PREVIEW, project, record)
        return go("activity", run=run.pk)
    raise Http404


def permitted_runs(ep, projects):
    return ep.runs.filter(~Q(kind=Kind.PREVIEW) | Q(project__in=projects.filter(active=True))).order_by("-created_at")


def add_status(ctx, ep, runs, request):
    try:
        transport.approved(ep)
        transport.key()
        ctx["ready"] = jobs.ready(ep)
        ctx["permitted"] = True
    except transport.Failure as error:
        ctx["policy_error"] = str(error)
    recent = runs.exclude(kind=Kind.CONFIG)
    selected = request.GET.get("run")
    if ctx["tab"] == "intelligence":
        drafts = recent.filter(kind=Kind.PREVIEW, state=State.OK, revision=ep.revision,
                               prompt_version=ep.prompt_version, policy_revision=F("project__selection_policy__revision"))
        query = request.GET.get("cve", "").strip().upper()[:20]
        if query:
            drafts = drafts.filter(cve_id__startswith=query)
        ctx.update(drafts=drafts.select_related("project")[:50], query=query)
        recent = drafts
    if selected:
        try:
            uid = uuid.UUID(selected)
        except ValueError:
            raise Http404
        run = get_object_or_404(recent, pk=uid)
    else:
        run = recent.filter(revision=ep.revision).first() if ctx["tab"] == "connection" else recent.first()
    checked = recent.filter(kind__in=jobs.CHECKS)
    current = checked.filter(revision=ep.revision)
    ctx.update(run=run, active=recent.filter(state__in=jobs.ACTIVE).first(),
               checked=checked.first(), passed=current.filter(state=State.OK).first(),
               available=jobs.budget(ep), cooling=ep.recover_at and ep.recover_at > now(),
               history=runs.select_related("project", "actor")[:40],
               queued=recent.filter(state__in=jobs.ACTIVE).count(),
               reviews=recent.filter(kind=Kind.PREVIEW, state=State.OK).count(),
               last_failure=recent.filter(state__in=(State.HELD, State.FAILED)).first())
    if run:
        ctx["used_prompt"] = ep.prompts.filter(version=run.prompt_version).first()
    ctx["steps"] = [(label, run.steps[i] if run and i < len(run.steps) else "")
                    for i, label in enumerate(transport.STAGES)]
    if run and run.draft and run.kind == Kind.PREVIEW:
        try:
            _, record = jobs.public_record(request.user, ep, run.project_id, run.cve_id, run.policy_revision)
            if (contract.digest(record) == run.evidence_hash and run.revision == ep.revision
                    and run.prompt_version == ep.prompt_version):
                checked_draft = contract.validate(contract.dump(run.draft), record)
                ctx.update(analysis.context(briefing.attach(record), checked_draft))
        except (jobs.Canceled, contract.InvalidOutput):
            pass
    elif run and run.kind == Kind.SAMPLE and run.draft:
        ctx.update(analysis.context(contract.SAMPLE, run.draft))
    ctx["can_test"] = (ctx.get("permitted") and not ctx["active"] and not ctx["cooling"]
                       and bool(ep.credential or ep.pending))
    if ctx["tab"] == "prompt":
        versions = list(ep.prompts.select_related("author").order_by("-version"))
        tests = {}
        for v, state in checked.filter(kind=Kind.SAMPLE).values_list("prompt_version", "state"):
            tests.setdefault(v, State(state).label)
        for version in versions:
            version.verdict = tests.get(version.version, "Untested")
        ctx["versions"] = versions
        ctx["default_prompt"] = next(v.text for v in versions if v.version == ep.prompt_version)
        if ctx["default_prompt"] != contract.DEFAULT_PROMPT:
            ctx["recommended"] = contract.DEFAULT_PROMPT


@sensitive_post_parameters("token")
@private
def manager(request, ctx):
    org = ctx["org"]
    if not jobs.manager(request.user, org):
        raise Http404
    tab = request.GET.get("tab", "connection")
    if tab not in TABS:
        raise Http404
    ctx.update(tabs=TABS, tab=tab, sample=contract.dump(contract.SAMPLE),
               default_prompt=contract.DEFAULT_PROMPT)
    if request.method == "POST":
        action = request.POST.get("action")
        try:
            with transaction.atomic():
                Organization.objects.select_for_update().get(pk=org.pk)
                ep = AIEndpoint.objects.select_for_update().filter(organization=org).first()
                if request.POST.get("revision") != str(ep.revision if ep else 0):
                    return HttpResponse("Configuration changed. Reload before continuing.", status=409)
                if ep and ep.runs.filter(state__in=jobs.ACTIVE).exists() and action not in ("revoke", "pause", "stop_drafts"):
                    raise jobs.Canceled("A call is still in progress.")
                response = mutate(request, ctx, ep, action)
                if response:
                    saved = AIEndpoint.objects.get(organization=org)
                    revision = saved.prompt_version if action in ("prompt","recommended","rollback") else saved.revision
                    project_id = request.POST.get("project") if action in ("start_drafts","stop_drafts","preview") else None
                    journal(org,request.user,"ai",action,saved,revision=revision,project=project_id)
                    return response
        except (jobs.Canceled, transport.Failure) as error:
            ctx["error"] = str(error)
    ep = AIEndpoint.objects.filter(organization=org).first()
    projects = authorized(request, org)
    if request.GET.get("poll"):
        if not ep:
            raise Http404
        current = permitted_runs(ep, projects).filter(state__in=jobs.ACTIVE).first()
        return JsonResponse({"active": bool(current), "steps": current.steps if current else []})
    ctx.update(ep=ep, revision=ep.revision if ep else 0)
    ctx.setdefault("form", EndpointForm(instance=ep))
    if tab in ("projects", "prompt"):
        ctx["choices"] = [decorate(p) for p in projects]
    if tab == "activity":
        ctx["synced"] = sync_time()
    if ep:
        add_status(ctx, ep, permitted_runs(ep, projects), request)
        if tab == "projects":
            can_start = ctx.get("ready") and ep.enabled and automatic.sample_passed(ep)
            ctx["auto_ready"] = can_start
            rules = {r.project_id: r for r in ep.draft_rules.filter(project__in=projects)}
            for project in ctx["choices"]:
                rule = rules.get(project.pk)
                project.drafting = rule
                if rule:
                    project.waiting = rule.matches.filter(state="waiting").count()
                    project.skipped = rule.matches.filter(state="skipped").order_by("-updated_at").first()
                if can_start and not (rule and rule.enabled):
                    try:
                        signature = automatic.confirmation(ep, project, request.user, rule)
                        project.consent = signing.dumps(signature, salt="drafts.start")
                    except (jobs.Canceled, transport.Failure):
                        pass
    if ctx.get("error") and request.POST.get("action") == "prompt":
        ctx["default_prompt"] = request.POST.get("text", "")[:12000]
        ctx["reason"] = request.POST.get("reason", "")[:240]
    return render(request, "operations/ai_manager.html", ctx)

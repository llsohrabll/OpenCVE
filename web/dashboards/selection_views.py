"""Private project policy editor and local selection preview."""
from django import forms
from django.contrib import messages
from django.core import signing
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db import DatabaseError, connection, transaction
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.crypto import salted_hmac
from django.utils.timezone import now

from authorization.permissions import PROJECT_AUTOMATIONS_MANAGE
from authorization.policies import get_project_permissions
from authorization.querysets import accessible_projects
from dashboards import selection as engine
from dashboards.models import SelectionPolicy
from dashboards.workspace import private
from projects.models import Project
from projects.services.subscriptions import project_subscription_vendor_keys

Mode = SelectionPolicy.Mode
RELOAD = "The project, permissions or selection changed. Reload and review your changes."
BULK = {"selected": "Use saved filters", "preview": "Preview only", "off": "Turn off"}


class RuleForm(forms.Form):
    mode = forms.ChoiceField(choices=Mode.choices)
    events = forms.MultipleChoiceField(choices=engine.EVENTS.items(), widget=forms.CheckboxSelectMultiple,
                                       required=False)
    scope = forms.MultipleChoiceField(widget=forms.CheckboxSelectMultiple, required=False)
    cvss = forms.DecimalField(required=False, min_value=0, max_value=10, decimal_places=1, max_digits=3)
    epss = forms.DecimalField(required=False, min_value=0, max_value=100, decimal_places=4, max_digits=7)
    kev = forms.ChoiceField(choices=engine.KEV.items(), required=False)
    unscored = forms.BooleanField(required=False)

    def __init__(self, project, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["scope"].choices = [(k, engine.label(k))
                                        for k in sorted(set(project_subscription_vendor_keys(project)))]

    def clean(self):
        data = super().clean()
        if data.get("mode") in (Mode.SELECTED, Mode.PREVIEW):
            if not data.get("events"):
                self.add_error("events", "Choose at least one event.")
            if not data.get("kev"):
                self.add_error("kev", "Choose a KEV setting.")
        return data

    def rules(self):
        if self.cleaned_data["mode"] == Mode.ALL:
            return dict(engine.DEFAULTS)
        rule = {key: self.cleaned_data[key] for key in engine.DEFAULTS}
        for key in ("epss", "cvss"):
            if rule[key] is not None:
                rule[key] = format(rule[key], "f")
        return rule


def sync_time():
    """Airflow may run in a separate database on custom installations."""
    try:
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SELECT to_regclass('dag_run')")
            if cursor.fetchone()[0]:
                cursor.execute("SELECT max(end_date) FROM dag_run WHERE dag_id='opencve' AND state='success'")
                return cursor.fetchone()[0]
    except DatabaseError:
        return None


def show_results(ctx, projects, period, page=1, overrides=None):
    report = engine.preview(projects, period, overrides)
    ctx.update(report=report, results=Paginator(report.rows, 20).get_page(page),
               synced=sync_time(), window=engine.WINDOWS[period])
    for project in projects:
        project.n_matches = report.counts[project.pk]


def authorized(request, org):
    return accessible_projects(request.user, org).select_related("selection_policy")


def can_edit(request, project):
    permissions = get_project_permissions(request.user, request.current_organization, project)
    return PROJECT_AUTOMATIONS_MANAGE in permissions


def decorate(project):
    project.paused = ("Project disabled" if not project.active else
                      "No subscriptions" if not project_subscription_vendor_keys(project) else "")
    policy = getattr(project, "selection_policy", None)
    project.mode = Mode(policy.mode) if policy else Mode.OFF
    project.summary = engine.describe(engine.rules_for(project))
    return project


def snapshot(project):
    policy = getattr(project, "selection_policy", None)
    return [str(project.pk), project.name, project.active, sorted(project_subscription_vendor_keys(project)),
            str(policy.pk) if policy else "", policy.revision if policy else 0]


def stamp(request, projects):
    data = [str(request.user.pk), str(request.current_organization.pk), [snapshot(p) for p in projects]]
    return salted_hmac("selection.snapshot", repr(data), algorithm="sha256").hexdigest()


def review_token(request, updates):
    return signing.dumps([stamp(request, [p for p, _, _ in updates]),
                          [[mode, rule] for _, mode, rule in updates]], salt="selection.confirm", compress=True)


def conflict():
    return HttpResponse(RELOAD, status=409)


@transaction.atomic
def confirm(request, ctx):
    try:
        digest, rules = signing.loads(request.POST.get("confirm", ""), salt="selection.confirm", max_age=900)
    except signing.BadSignature:
        return conflict()
    ids = request.POST.getlist("project")
    # Lock parent rows as well as existing policies. A new policy has no row to lock yet.
    try:
        allowed = authorized(request, ctx["org"]).filter(pk__in=ids)
    except ValidationError:
        return conflict()
    list(Project.objects.filter(pk__in=allowed.values("pk")).order_by("pk").select_for_update())
    projects = list(allowed.order_by("pk"))
    if not projects or len(ids) != len(projects) or stamp(request, projects) != digest:
        return conflict()
    for project in projects:
        if not can_edit(request, project):
            raise Http404
    for project, (mode, rule) in zip(projects, rules, strict=True):
        if decorate(project).paused and mode != Mode.OFF:
            return conflict()
        current = getattr(project, "selection_policy", None)
        if current and current.mode == mode and current.rules == rule:
            continue
        SelectionPolicy.objects.update_or_create(
            project=project,
            defaults=dict(mode=mode, rules=rule, updated_by=request.user,
                          enabled_since=now() if mode in (Mode.ALL, Mode.SELECTED) else None,
                          revision=current.revision + 1 if current else 1),
        )
        from dashboards.governance.audit import log as journal
        journal(ctx["org"],request.user,"selection","save",project,project=project,mode=mode,
                revision=current.revision + 1 if current else 1)
    messages.success(request, "Selection saved. No summaries or messages were sent.")
    return redirect("selection")


def review(request, ctx, updates, period):
    updates.sort(key=lambda row: row[0].pk)
    projects = []
    overrides = {}
    for p, mode, rule in updates:
        p.proposed = Mode(mode)
        p.proposed_text = engine.describe(rule)
        p.proposed_scope = list(map(engine.label, rule["scope"]))
        projects.append(p)
        overrides[p.pk] = rule
    ctx.update(confirm=review_token(request, updates), reviewing=projects)
    show_results(ctx, projects, period, overrides=overrides)
    return render(request, "operations/selection_review.html", ctx)


@private
def selection(request, ctx):
    if request.method == "POST" and "confirm" in request.POST:
        return confirm(request, ctx)
    source = request.POST if request.method == "POST" else request.GET
    period = source.get("period", "7d")
    if period not in engine.WINDOWS:
        return HttpResponse("Unknown time window.", status=400)
    projects = [decorate(p) for p in authorized(request, ctx["org"])]
    eligible = [p for p in projects if not p.paused]
    selected = source.getlist("project")
    if not selected and "pick" not in source and request.method == "GET":
        selected = [str(p.pk) for p in eligible if p.mode != Mode.OFF]
        if not selected and not any(hasattr(p, "selection_policy") for p in projects):
            selected = [str(p.pk) for p in eligible if p.name.casefold() in ("products", "vendors")]
            ctx["pilot"] = bool(selected)
    checked = set(selected)
    picked = [p for p in eligible if str(p.pk) in checked]
    if len(picked) != len(selected):
        raise Http404
    for p in picked:
        p.checked = True
    if request.method == "POST":
        mode = source.get("bulk")
        if not picked or mode not in BULK:
            return HttpResponse("Check at least one project and choose an action.", status=400)
        if request.POST.get("stamp") != stamp(request, projects):
            return conflict()
        if any(not can_edit(request, p) for p in picked):
            raise Http404
        return review(request, ctx, [(p, mode, engine.rules_for(p)) for p in picked], period)
    ctx.update(choices=projects, periods=engine.WINDOWS, period=period, picked=picked,
               bulk=BULK, stamp=stamp(request, projects))
    if picked:
        ctx["can_bulk"] = ctx["admin"] or all(can_edit(request, p) for p in picked)
        show_results(ctx, picked, period, source.get("page"))
    return render(request, "operations/selection.html", ctx)


@private
def selection_rule(request, ctx, pk):
    project = decorate(get_object_or_404(authorized(request, ctx["org"]), pk=pk))
    edit = can_edit(request, project)
    rule = engine.rules_for(project)
    subscribed = set(project_subscription_vendor_keys(project))
    missing = sorted(set(rule["scope"]) - subscribed)
    initial = {**rule, "mode": project.mode, "scope": sorted(set(rule["scope"]) & subscribed)}
    form = RuleForm(project, request.POST if request.method == "POST" else None, initial=initial)
    period = request.POST.get("period", "7d")
    if request.method == "POST":
        if not edit:
            raise Http404
        if request.POST.get("stamp") != stamp(request, [project]):
            return conflict()
        if period not in engine.WINDOWS:
            return HttpResponse("Unknown time window.", status=400)
        if form.is_valid():
            mode = form.cleaned_data["mode"]
            if project.paused and mode != Mode.OFF:
                form.add_error("mode", "Enable the project and add subscriptions first.")
            elif missing and not form.cleaned_data["scope"] and mode in (Mode.PREVIEW, Mode.SELECTED) and not request.POST.get("reset"):
                form.add_error("scope", "Choose a subscription or confirm use of all current subscriptions.")
            else:
                rules = rule if mode == Mode.OFF else form.rules()
                return review(request, ctx, [(project, mode, rules)], period)
    ctx.update(target=project, edit=edit, form=form, periods=engine.WINDOWS, period=period,
               missing=list(map(engine.label, missing)), stamp=stamp(request, [project]))
    return render(request, "operations/selection_rule.html", ctx)

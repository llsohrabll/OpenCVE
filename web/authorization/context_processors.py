def accessible_projects_for_request(request):
    """Context processor: projects visible in the sidebar for the current user."""
    if not request.user.is_authenticated:
        return {"accessible_projects": []}
    org = getattr(request, "current_organization", None)
    if not org:
        return {"accessible_projects": []}
    from authorization.context import get_authorization_context

    ctx = get_authorization_context(request)
    from authorization.permissions import ORG_AUDIT_LOGS_VIEW
    from authorization.policies import is_org_admin_or_owner
    return {"accessible_projects": list(ctx.accessible_projects()),
            "can_audit": request.user.is_active and ctx.has_org_permission(ORG_AUDIT_LOGS_VIEW),
            "can_recover": request.user.is_active and request.user.is_staff and request.user.is_superuser
                           and is_org_admin_or_owner(ctx.membership)}

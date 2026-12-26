from rest_framework import permissions

from opencve.api.v2.scopes import APIScope, token_has_scope


class IsAuthenticatedOrOrganizationToken(permissions.IsAuthenticated):
    """Apply the same resource boundaries on the legacy read-only endpoints."""

    def has_permission(self, request, view):
        token = getattr(request, "api_token", None)
        if token is None:
            return super().has_permission(request, view)
        if request.method not in permissions.SAFE_METHODS:
            return False
        scope = {
            "cves.resources": APIScope.CATALOG_READ,
            "organizations.resources": APIScope.ORG_READ,
            "projects.resources": APIScope.PROJECTS_READ,
        }.get(view.__class__.__module__)
        return scope is not None and token_has_scope(token, scope)

"""Keep the ordinary allauth account, MFA and session URLs. Omit recovery handlers."""
from allauth import urls as allauth_urls
from allauth.account import urls as account_urls
from django.urls import include, path, URLResolver

from users.admission import ProtectedReauthentication
from users.views import CustomLoginView


def is_recovery(pattern):
    name = getattr(pattern, "name", "") or ""
    return "reset_password" in name or "password_reset" in name or "password/reset" in str(pattern.pattern)

protected_routes = {
    "account_login": CustomLoginView,
    "account_reauthenticate": ProtectedReauthentication,
}
accounts = []
for route in account_urls.urlpatterns:
    if is_recovery(route):
        continue
    view = protected_routes.get(getattr(route, "name", None))
    if view:
        route = path(str(route.pattern), view.as_view(), name=route.name)
    accounts.append(route)
urlpatterns = []
for route in allauth_urls.urlpatterns:
    if isinstance(route, URLResolver) and route.urlconf_module is account_urls:
        urlpatterns.append(path("", include(accounts)))
    else:
        urlpatterns.append(route)

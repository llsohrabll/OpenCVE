"""Keep the ordinary allauth account, MFA and session URLs. Omit recovery handlers."""
from allauth import urls as allauth_urls
from allauth.account import urls as account_urls
from django.urls import include, path, URLResolver

def is_recovery(pattern):
    name = getattr(pattern, "name", "") or ""
    return "reset_password" in name or "password_reset" in name or "password/reset" in str(pattern.pattern)

accounts = [p for p in account_urls.urlpatterns if not is_recovery(p)]
urlpatterns = []
for route in allauth_urls.urlpatterns:
    if isinstance(route, URLResolver) and route.urlconf_module is account_urls:
        urlpatterns.append(path("", include(accounts)))
    else:
        urlpatterns.append(route)

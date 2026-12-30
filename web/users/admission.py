"""Server-side admission for local browser credentials and legacy API clients."""

from functools import lru_cache
from ipaddress import ip_address
from socket import getaddrinfo, gaierror
from time import monotonic

from allauth.account.views import ReauthenticateView
from django.conf import settings
from django.contrib import admin
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.http import HttpResponseRedirect
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_safe

from users.challenge_media import render_challenge
from users.login_protection import policy
from users.password_backend import admitted


@lru_cache(maxsize=2)
def _gateway_peers(bucket):
    # Compose's own resolver. Never look up a client-supplied host.
    return frozenset(ip_address(entry[4][0]) for entry in getaddrinfo("nginx", 80))


class LoginPeer:
    """The public proxy overwrites X-Real-IP. Other sockets cannot supply it."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        peer = request.META.get("REMOTE_ADDR", "")
        if settings.LOGIN_COMPOSE_PROXY and request.META.get("HTTP_X_REAL_IP"):
            try:
                if ip_address(peer) in _gateway_peers(int(monotonic() // 15)):
                    peer = str(ip_address(request.META["HTTP_X_REAL_IP"]))
            except (ValueError, gaierror):
                # If proxy trust cannot be established use the socket budget.
                pass
        request.nw_client_ip = peer
        return self.get_response(request)


def _one(data, field):
    values = data.getlist(field)
    return values[0] if len(values) == 1 else ""


@sensitive_variables()
def _answer(data):
    parts = [_one(data, f"challenge_object_{i}") for i in range(6)]
    if any(parts):
        if "challenge_answer" in data or any(len(v) != 1 for v in parts):
            return ""
        return "".join(parts)
    return _one(data, "challenge_answer")


class BrowserCheck:
    """Never bind a password form until both admission decisions succeed."""

    challenge_purpose = "login"
    http_method_names = ["get", "post", "head", "options"]

    @method_decorator(never_cache)
    @method_decorator(sensitive_post_parameters())
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        return super().get_context_data(
            challenge_enabled=True, challenge_purpose=self.challenge_purpose, **kwargs
        )

    def _render(self, *, status=200, error="", challenge=None, retry=0):
        # Even rendering form.errors on a bound Django form triggers full_clean.
        kwargs = self.get_form_kwargs()
        kwargs.pop("data", None)
        kwargs.pop("files", None)
        form = self.get_form_class()(**kwargs)
        context = self.get_context_data(
            form=form, challenge=challenge, challenge_error=error
        )
        response = self.render_to_response(context, status=status)
        if retry:
            response["Retry-After"] = str(retry)
        return response

    def _issue(self):
        data = self.request.POST
        mode = data.get("challenge_mode", "image")
        if mode not in ("image", "objects"):
            raise policy.Denied()
        return policy.issue(
            self.request, self.challenge_purpose,
            lambda answer: render_challenge(answer, mode),
            form_id=_one(data, "challenge_form"),
            extended=data.get("challenge_extended") == "1", mode=mode,
        )

    def _denied(self, exc):
        messages = {
            "invalid": "The security check was unsuccessful. Please request a new check.",
            "expired": "This check has expired. Please request a new one.",
            "unavailable": "Sign-in is temporarily unavailable. Please try again later.",
            "limited": f"Too many attempts. Try again in {exc.retry_after} seconds.",
        }
        return self._render(status=exc.status, error=messages[exc.code], retry=exc.retry_after)

    @sensitive_variables()
    def post(self, request, *args, **kwargs):
        data = request.POST
        reauth = self.challenge_purpose == "reauthenticate"
        try:
            if "security_action" in data:
                if _one(data, "security_action") != "issue":
                    raise policy.Denied()
                return self._render(challenge=self._issue())
            policy.consume(
                request, self.challenge_purpose, _one(data, "challenge_form"),
                _one(data, "challenge_handle"), _answer(data),
                mode="objects" if "challenge_object_0" in data else "image",
            )
            identifier = "" if reauth else _one(data, "login").strip()
            if not _one(data, "password") or (not reauth and not identifier):
                raise policy.Denied()
            ticket = policy.reserve(request, identifier, user=request.user if reauth else None)
            try:
                form = self.get_form()
                with admitted(request, ticket):
                    accepted = form.is_valid() and (reauth or form.user.is_active)
            except Exception:
                # The check was already committed. Do not retry credentials.
                policy.failure(ticket)
                raise policy.Denied("unavailable", 30) from None
            if not accepted:
                policy.failure(ticket)
                return self._render(
                    status=400,
                    error="Sign-in was unsuccessful. Check your details and try again.",
                    challenge=self._issue(),
                )
            policy.release(ticket)
            if reauth:
                policy.revoke(request)
            else:
                # Survives allauth's MFA continuation. Django's final login
                # signal clears failures only for the authenticated account.
                request.session["nw_password_pending"] = str(form.user.pk)
            return self.form_valid(form)
        except policy.Denied as exc:
            return self._denied(exc)


class ProtectedReauthentication(BrowserCheck, ReauthenticateView):
    challenge_purpose = "reauthenticate"


@never_cache
@require_safe
def staff_entry(request, extra_context=None):
    """The admin site never evaluates a separate password."""
    if request.user.is_authenticated and not admin.site.has_permission(request):
        raise PermissionDenied
    target = request.GET.get("next", "")
    if not url_has_allowed_host_and_scheme(
        target, {request.get_host()}, require_https=request.is_secure()
    ) or not target.startswith(reverse("admin:index")):
        target = reverse("admin:index")
    if admin.site.has_permission(request):
        return HttpResponseRedirect(target)
    return redirect_to_login(target, reverse("account_login"))

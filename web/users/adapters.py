from allauth.account.adapter import DefaultAccountAdapter
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.conf import settings

from mail_styles import add_html


class AccountAdapter(DefaultAccountAdapter):
    def get_client_ip(self, request):
        return getattr(request, "nw_client_ip", None) or request.META.get("REMOTE_ADDR", "127.0.0.1")

    def render_mail(self, template_prefix, email, context, headers=None):
        msg = super().render_mail(template_prefix, email, context, headers=headers)
        return add_html(msg, settings.WEB_BASE_URL)

    def is_open_for_signup(self, request):
        return getattr(settings, "ENABLE_REGISTER", True)


class SocialAccountAdapter(DefaultSocialAccountAdapter):
    def is_open_for_signup(self, request, sociallogin):
        return getattr(settings, "ENABLE_REGISTER", True)

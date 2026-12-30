"""Only template-authored inline scripts receive the current response nonce."""
import secrets

from django.utils.cache import patch_cache_control


class ContentSecurityPolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        nonce = request.csp_nonce = secrets.token_urlsafe(24)
        response = self.get_response(request)
        if response.get("Content-Type", "").startswith("text/html"):
            response["Content-Security-Policy"] = (
                "default-src 'self'; base-uri 'none'; object-src 'none'; "
                "frame-ancestors 'none'; form-action 'self'; "
                f"script-src 'self' 'nonce-{nonce}'; script-src-attr 'none'; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' data: https://fonts.gstatic.com; "
                "img-src 'self' data: https:; connect-src 'self'; worker-src 'self' blob:"
            )
            view = getattr(request, "resolver_match", None)
            if getattr(view, "url_name", "") in {"account_login", "account_reauthenticate"}:
                response["Content-Security-Policy"] = (
                    "default-src 'self'; base-uri 'none'; object-src 'none'; "
                    "frame-ancestors 'none'; form-action 'self'; "
                    f"script-src 'self' 'nonce-{nonce}'; script-src-attr 'none'; "
                    "style-src 'self' 'unsafe-inline'; font-src 'self' data:; "
                    "img-src 'self' data:; media-src 'self' data:; connect-src 'self'"
                )
            # Never serve cached HTML with a new header or reuse a nonce.
            patch_cache_control(response, private=True, no_store=True)
        return response

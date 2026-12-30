"""Password budget for the existing Basic authentication compatibility route."""

from django.views.decorators.debug import sensitive_variables
from rest_framework.authentication import BasicAuthentication
from rest_framework.exceptions import AuthenticationFailed, Throttled, APIException

from users.login_protection import policy
from users.password_backend import admitted


class LoginUnavailable(APIException):
    status_code = 503
    default_detail = "Authentication is temporarily unavailable."


class LimitedBasicAuthentication(BasicAuthentication):
    """Keep legacy v1 clients sessionless under the shared account budget."""

    @sensitive_variables()
    def authenticate_credentials(self, userid, password, request=None):
        try:
            ticket = policy.reserve(request, userid)
            try:
                with admitted(request, ticket):
                    result = super().authenticate_credentials(userid, password, request)
            except AuthenticationFailed:
                policy.failure(ticket)
                raise
            except Exception:
                policy.failure(ticket)
                raise LoginUnavailable() from None
            policy.release(ticket)
            return result
        except policy.Denied as exc:
            if exc.code == "limited":
                raise Throttled(wait=exc.retry_after) from None
            if exc.code == "unavailable":
                raise LoginUnavailable() from None
            raise AuthenticationFailed("Invalid credentials.") from None

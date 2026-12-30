"""Evaluate the reserved principal once, including legacy Basic requests."""

from contextlib import contextmanager

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.core.exceptions import PermissionDenied
from django.views.decorators.debug import sensitive_variables


@contextmanager
def admitted(request, ticket):
    # A local Python object for this call only. Nothing is written to a
    # session, cookie or client header. A second authenticate() cannot reuse it.
    request._nw_ticket = ticket
    try:
        yield
    finally:
        request.__dict__.pop("_nw_ticket", None)


class AdmittedBackend(ModelBackend):
    @sensitive_variables()
    def authenticate(self, request, password=None, **credentials):
        if request is None or password is None:
            return None
        ticket = request.__dict__.pop("_nw_ticket", None)
        if ticket is None:
            # Stop the chain, including legacy backends retained to load
            # authenticated sessions created before the upgrade.
            raise PermissionDenied
        user = ticket.user
        if user is None:
            get_user_model()().set_password(password)
            raise PermissionDenied
        if not user.check_password(password) or not self.user_can_authenticate(user):
            raise PermissionDenied
        return user

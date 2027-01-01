import re
import ssl
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django import forms
from django.core.validators import validate_email

from dashboards.ai import contract, transport
from . import followups, matrix, providers, smart, stable_alerts
from .models import MODES, PRIORITIES


def secret_field(label, **kwargs):
    return forms.CharField(label=label, strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}), **kwargs)


class ChannelForm(forms.Form):
    FIELDS = {"element": ("server", "user", "access", "refresh"), "telegram": ("token",), "bale": ("token",)}
    name = forms.CharField(max_length=64, label="Connection name")
    server = forms.ChoiceField(label="Approved homeserver")
    user = forms.CharField(max_length=255, label="Expected sender account, for example @nightwatch:example.org",
                           widget=forms.TextInput(attrs={"autocomplete": "off", "dir": "ltr"}))
    access = secret_field("Access token of a new session made only for Nightwatch", max_length=4096, required=False)
    refresh = secret_field("Refresh token (only if your homeserver issues one)", max_length=4096, required=False)
    token = forms.CharField(max_length=256, required=False, label="Bot Token", strip=False,
                            widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
    host = forms.CharField(max_length=253, label="SMTP hostname or IP")
    ip = forms.GenericIPAddressField(required=False, label="Relay IP (required for private networks)")
    port = forms.TypedChoiceField(choices=[(n, n) for n in (587, 465, 25, 2525)], coerce=int, initial=587)
    security = forms.ChoiceField(choices=[("starttls", "STARTTLS required"), ("implicit", "Implicit TLS")], label="Encryption")
    auth = forms.ChoiceField(choices=[("password", "Username and password"), ("relay", "Anonymous relay · no username or password")],
                             label="Authentication")
    username = forms.CharField(required=False, max_length=254, widget=forms.TextInput(attrs={"autocomplete": "off"}))
    password = forms.CharField(required=False, max_length=1024, strip=False, label="Password or app password",
                               widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
    sender = forms.EmailField(label="From address")
    display = forms.CharField(label="Sender name", max_length=80, required=False)
    reply_to = forms.EmailField(label="Reply-To (optional)", required=False)
    ca = forms.CharField(label="Private CA certificate (optional PEM, public certificate only)", max_length=16384,
                         required=False, widget=forms.Textarea(attrs={"rows": 3}))

    def __init__(self, channel, *args, **kwargs):
        self.channel = channel
        super().__init__(*args, initial={"name": channel.name, **channel.config}, **kwargs)
        special = {f for group in self.FIELDS.values() for f in group}
        wanted = self.FIELDS.get(channel.provider) or set(self.fields) - special
        for field in list(self.fields):
            if field != "name" and field not in wanted:
                del self.fields[field]
        if channel.provider == matrix.PROVIDER:
            self.fields["server"].choices = [(name, name) for name in matrix.destinations()]

    def clean_ca(self):
        value = self.cleaned_data["ca"]
        if value and not re.fullmatch(r"(?:-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----\s*)+", value):
            raise forms.ValidationError("Enter public PEM certificates only.")
        return value

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        original = self.channel.config
        self.config = {}
        if self.channel.provider == matrix.PROVIDER:
            self.config = {"server": data["server"], "user": data["user"]}
            if not matrix.whole(matrix.USER, data["user"]):
                self.add_error("user", "Enter the full account ID, such as @nightwatch:example.org.")
            tokens = {k: data[k] for k in ("access", "refresh") if data[k]}
            for name, value in tokens.items():
                if not matrix.whole(matrix.TOKEN, value, 4096):
                    self.add_error(name, "Paste only the token, without spaces or quotes.")
            if "refresh" in tokens and "access" not in tokens:
                self.add_error("access", "Enter both tokens of the same session.")
            self.secret = tokens and contract.dump(tokens)
        elif self.channel.provider != "smtp":
            self.secret = data["token"]
            if self.secret and not providers.TOKEN.fullmatch(self.secret):
                self.add_error("token", "Paste only the Bot Token, without a URL or spaces.")
        else:
            cfg = self.config = {k: v for k, v in data.items() if k not in ("name", "password")}
            cfg["host"] = cfg["host"].lower()
            try:
                if transport.DNS.fullmatch(cfg["host"]):
                    if cfg["ip"]:
                        cfg["ip"] = transport.safe_ip(cfg["ip"])
                else:
                    addr = transport.safe_ip(cfg["host"])
                    if cfg["ip"] and addr != cfg["ip"]:
                        self.add_error("ip", "The two addresses must match.")
                    cfg["ip"] = cfg["host"] = addr
            except transport.Failure:
                self.add_error("host", "Use a permitted relay name or IP without a URL, path or port.")
            if cfg["ca"]:
                try:
                    providers.tls_context(cfg["ca"])
                except (ValueError, ssl.SSLError):
                    self.add_error("ca", "Enter public PEM certificates only.")
            if any(not v.isascii() for v in (cfg["sender"], cfg["reply_to"], cfg["username"], data["password"])):
                raise forms.ValidationError("Use ASCII SMTP credentials and addresses. Sender names can be Persian.")
            if any(re.search(r"[\r\n\x00]", v) for v in (cfg["display"], cfg["username"], data["password"])):
                raise forms.ValidationError("Remove control characters from the fields.")
            self.secret = data["password"]
            if cfg["auth"] == "relay":
                if self.secret or cfg["username"]:
                    raise forms.ValidationError("Anonymous delivery does not use a username or password. Clear both fields.")
                return data
            if not cfg["username"]:
                self.add_error("username", "Enter the SMTP username.")
        if not self.secret and (not self.channel.credential or self.config != original):
            self.add_error({"smtp": "password", matrix.PROVIDER: "access"}.get(self.channel.provider, "token"),
                           "Enter a credential for this configuration.")
        return data


class RecipientForm(forms.Form):
    alias = forms.CharField(max_length=64, label="Recipient alias")
    address = forms.CharField(max_length=255)
    quiet = forms.BooleanField(required=False, label="Send daily and weekly digests as quiet notices",
                               help_text="Element usually shows these without an alert. Urgent and single alerts are not affected.")
    projects = forms.ModelMultipleChoiceField(queryset=None, widget=forms.CheckboxSelectMultiple,
                                              label="Projects allowed to use this recipient")

    def __init__(self, channel, projects, *args, **kwargs):
        self.channel = channel
        super().__init__(*args, **kwargs)
        self.fields["projects"].queryset = projects
        self.fields["projects"].label_from_instance = lambda p: p.name
        self.fields["address"].label = {"smtp": "One email address", matrix.PROVIDER: "Internal room ID, starting with !"}.get(
            channel.provider, "Chat ID or @channel username")
        if channel.provider == matrix.PROVIDER:
            self.fields["address"].widget.attrs["dir"] = "ltr"
        else:
            del self.fields["quiet"]

    def clean_address(self):
        value = self.cleaned_data["address"]
        if self.channel.provider == "smtp":
            validate_email(value)
            if not value.isascii():
                raise forms.ValidationError("Use an ASCII mailbox address.")
        elif self.channel.provider == matrix.PROVIDER:
            # A name or # alias can be pointed at another room later. The internal ID cannot.
            if not matrix.whole(matrix.ROOM, value):
                raise forms.ValidationError("Use the internal room ID from Element: Room settings → Advanced. "
                                            "It starts with an exclamation mark. Room names and # addresses are not accepted.")
        elif not providers.CHAT.fullmatch(value):
            raise forms.ValidationError("Use the numeric chat ID (including a leading minus) or @channel.")
        return value


class RouteForm(forms.Form):
    project = forms.ModelChoiceField(queryset=None)
    recipient = forms.ModelChoiceField(queryset=None)
    mode = forms.ChoiceField(choices={k:v for k,v in MODES.items() if k != "smart"}, label="Delivery mode")
    priority = forms.ChoiceField(choices=PRIORITIES)
    reviewer = forms.ModelChoiceField(queryset=None, required=False, label="Assigned reviewer for AI summaries")
    timezone = forms.CharField(max_length=64, initial="Asia/Tehran", label="Time zone")
    daily_at = forms.TimeField(initial="08:30", widget=forms.TimeInput(format="%H:%M", attrs={"type": "time"}),
                               label="Daily digest time")
    quiet_start = forms.TimeField(required=False, widget=forms.TimeInput(attrs={"type": "time"}))
    quiet_end = forms.TimeField(required=False, widget=forms.TimeInput(attrs={"type": "time"}))
    authorize = forms.BooleanField(label="Authorize this delivery rule for the selected recipient")

    def __init__(self, projects, recipients, reviewers, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["project"].queryset = projects
        self.fields["project"].label_from_instance = lambda p: p.name
        self.fields["recipient"].queryset = recipients
        self.fields["reviewer"].queryset = reviewers
        self.fields["reviewer"].label_from_instance = lambda u: u.get_username()

    def clean_timezone(self):
        value = self.cleaned_data["timezone"]
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError, UnicodeError):
            raise forms.ValidationError("Choose an IANA zone such as Asia/Tehran or UTC.")
        return value

    def clean(self):
        data = super().clean()
        a, b = data.get("quiet_start"), data.get("quiet_end")
        if bool(a) != bool(b) or a and a == b:
            raise forms.ValidationError("Choose two distinct quiet hours or leave both blank.")
        if data.get("mode") == "review" and not data.get("reviewer"):
            self.add_error("reviewer", "Choose an authorized reviewer.")
        return data


class AutomationForm(RouteForm):
    mode = priority = authorize = None
    weekday = forms.TypedChoiceField(choices=list(enumerate(smart.DAYS)), coerce=int, initial=0, label="Weekly report day")
    patch = forms.BooleanField(required=False, initial=True,
        label="Send new patch references immediately to prior recipients")
    updates = forms.BooleanField(required=False, initial=True,
        label="Request updated daily analysis for previously notified material changes")
    fallback = forms.BooleanField(required=False,
        label="Allow facts only after a confirmed AI failure and a 30-minute wait")
    bypass = forms.BooleanField(required=False,
        label="Allow immediate Critical and new KEV alerts during quiet hours")

    followup = forms.ChoiceField(required=False, initial="off", label="When a fix is confirmed after an alert",
        choices=followups.MODES)
    followup_severity = forms.ChoiceField(choices=followups.SEVERITIES, required=False, initial="high",
        label="Severity for these follow-ups")
    followup_releases = forms.CharField(max_length=200, required=False, label="Only these products or releases",
        widget=forms.TextInput(attrs={"placeholder": "Windows 11, bookworm"}))
    followup_cap = forms.IntegerField(min_value=1, max_value=50, required=False, initial=followups.CAP,
        label="Follow-up messages per day")
    stable_escalate = forms.BooleanField(required=False,
        label="Send one more alert if a High CVE becomes Critical")
    stable_cap = forms.IntegerField(min_value=1, max_value=200, required=False, initial=stable_alerts.CAP,
        label="Stable alerts per day")
    stable_hours = forms.IntegerField(min_value=1, max_value=168, required=False, initial=stable_alerts.HOURS,
        label="Stop trying after (hours)")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["recipient"].required = False
        self.fields["backup"] = forms.ModelChoiceField(queryset=self.fields["reviewer"].queryset,
            required=False, label="Backup reviewer", help_text="Either reviewer can decide. Assignments are logged.")
        self.fields["backup"].label_from_instance = lambda u: u.get_username()
        self.fields["daily_at"].label = "Report time"
        self.fields["quiet_start"].label = "Quiet hours start"
        self.fields["quiet_end"].label = "Quiet hours end"
        for key, (label, initial) in smart.CONDITIONS.items():
            choices = {action: title for action, title in smart.ACTIONS.items()
                       if action not in (smart.auto_email.ACTION, stable_alerts.ACTION) or key in smart.auto_email.BANDS}
            self.fields[key] = forms.ChoiceField(label=label, choices=choices, initial=initial)
        self.order_fields(["project", "recipient", *smart.CONDITIONS, "patch", "updates", "reviewer", "backup",
                           "fallback", *stable_alerts.OPTIONS, *followups.OPTIONS, "timezone", "daily_at", "weekday", "quiet_start", "quiet_end", "bypass"])

    def followup_options(self):
        """Rules without follow-ups keep the exact stored shape they had before this option existed."""
        v = self.cleaned_data
        if v["followup"] not in ("first", "changes"):
            return {}
        return dict(followup=v["followup"], followup_severity=v["followup_severity"] or "high",
                    followup_releases=", ".join(filter(None, map(str.strip, v["followup_releases"].split(",")))),
                    followup_cap=v["followup_cap"] or followups.CAP)

    def clean(self):
        data = super().clean()
        if {data.get(k) for k in stable_alerts.BANDS} == {stable_alerts.ACTION, smart.auto_email.ACTION}:
            raise forms.ValidationError("Use either stable alerts or automatic email in one rule, not both.")
        return data

    def stable_options(self):
        """Stored only when a rule uses stable alerts, so every other rule keeps its exact shape."""
        v = self.cleaned_data
        if stable_alerts.ACTION not in (v["critical"], v["high"]):
            return {}
        return dict(stable_escalate=v["stable_escalate"], stable_cap=v["stable_cap"] or stable_alerts.CAP,
                    stable_hours=v["stable_hours"] or stable_alerts.HOURS)

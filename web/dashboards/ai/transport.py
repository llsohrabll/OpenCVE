"""HTTPS adapter. Resolve once per connection, then connect to the approved numeric address."""
import http.client
import ipaddress
import json
import os
import re
import socket
import signal
import threading
from contextlib import contextmanager
import ssl
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .contract import DEFAULT_PROMPT, FIELDS, InvalidOutput, digest, dump, validate
from .streaming import Failure, read_chat

STAGES = ("Destination", "Network", "TLS", "API and token", "Model and Persian output")
CA_FILE = Path("/app/ai-trust/ca.crt")
LIMIT = 256 * 1024
DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
PATH = re.compile(r"(?:/[a-zA-Z0-9_-]+){1,6}")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_/-]{0,149}")


def key():
    try:
        return Fernet(os.environ.get("AI_SECRET_KEY", "").encode())
    except (ValueError, TypeError):
        raise Failure("Configure AI_SECRET_KEY in the deployment first.") from None


def ca():
    try:
        return CA_FILE.read_bytes() if CA_FILE.exists() else b""
    except OSError:
        raise Failure("The operator CA file cannot be read.") from None


def destination(ep):
    allowed = sorted(x for x in os.environ.get("AI_DESTINATIONS", "").split()
                     if x.startswith(ep.authority + ep.path + "="))
    return [str(ep.organization_id), ep.authority, ep.ip, ep.path, allowed]


def signature(ep):
    routing = [ep.response_model, ep.reasoning_effort] if ep.response_model or ep.reasoning_effort else []
    return digest([destination(ep), ep.revision, ep.prompt_version, ep.model, ep.seconds, *routing,
                   os.environ.get("AI_DESTINATIONS", ""), digest(ca().hex()),
                   digest(os.environ.get("AI_SECRET_KEY", ""))])


def configuration(ep):
    """What decides a model's answers. A saved revision, token or limit is not part of it."""
    return digest([destination(ep), ep.model, ep.response_model or ep.model, ep.reasoning_effort,
                   os.environ.get("AI_DESTINATIONS", ""), digest(ca().hex())])


def encrypt(ep, token):
    if not re.fullmatch(r"[!-~]{1,2048}", token):
        raise Failure("Enter a token without spaces or a Bearer prefix.")
    return key().encrypt(dump([destination(ep), token]).encode()).decode()


def decrypt(ep):
    try:
        binding, value = json.loads(key().decrypt((ep.pending or ep.credential).encode()))
    except (ValueError, InvalidToken, TypeError):
        raise Failure("Credential unavailable. Replace it or restore the encryption key.") from None
    if binding != destination(ep):
        raise Failure("Replace the token for this destination.")
    return value


def safe_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise Failure("Invalid approved IP address.") from None
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    if ("%" in str(value) or address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_reserved or address.is_unspecified or str(address) == "168.63.129.16"
            or getattr(address, "ipv4_mapped", None) or getattr(address, "sixtofour", None)
            or not (address.is_global or any(address in ipaddress.ip_network(n) for n in private))):
        raise Failure("Destination outside approved policy.")
    return str(address)


def approved(ep, resolve=False):
    if (not ep.domain and not ep.ip or ep.domain and not DNS.fullmatch(ep.domain)
            or not PATH.fullmatch(ep.path) or ep.path.endswith(("/chat/completions", "/models"))
            or not MODEL.fullmatch(ep.model) or not 1 <= ep.port <= 65535):
        raise Failure("Invalid API destination, path or model ID.")
    prefix = ep.authority + ep.path + "="
    approved_ips = {safe_ip(entry[len(prefix):]) for entry in os.environ.get("AI_DESTINATIONS", "").split()
                    if entry.startswith(prefix)}
    if not approved_ips or ep.ip and safe_ip(ep.ip) not in approved_ips:
        raise Failure("Destination outside approved policy.")
    if not ep.domain or not resolve:
        return ep.ip
    try:
        answers = {safe_ip(record[4][0]) for record in
                   socket.getaddrinfo(ep.domain, ep.port, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        raise Failure("Domain did not resolve.") from None
    if not answers or not answers <= approved_ips or ep.ip and ep.ip not in answers:
        raise Failure("DNS returned a destination outside approved policy.")
    return ep.ip or sorted(answers)[0]


def status(code, sample):
    if 300 <= code < 400:
        raise Failure("Redirect blocked. Check the exact API path.")
    if code == 404:
        raise Failure("Model or chat route not found." if sample else "Model listing route not found.")
    if code in (504, 524):
        raise Failure("Upstream timed out. Check model latency and reasoning settings.")
    if code >= 500:
        raise Failure("AI service unavailable.")
    if code != 200:
        raise Failure({400: "Request rejected. Check model and API format.",
                       401: "API rejected the token.", 403: "Insufficient permission.",
                       429: "Provider rate limit reached."}.get(code, "Unexpected API response."))


@contextmanager
def deadline(seconds):
    # The Linux worker runs one call on its main thread. Also bound slow streaming responses.
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        yield
        return

    def expired(*_):
        raise TimeoutError()

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def request(ep, body, progress, guard):
    stage = 0
    try:
        guard()
        with deadline(5):
            ip = approved(ep, resolve=True)
        progress(0, "Approved address")
        stage = 1
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(3)
            raw.connect((ip, ep.port))
            progress(1, "TCP connected")
            stage = 2
            ctx = ssl.create_default_context()
            trust = ca()
            if trust:
                ctx.load_verify_locations(cadata=trust.decode("ascii"))
            with ctx.wrap_socket(raw, server_hostname=ep.domain or ep.ip) as tls:
                progress(2, "Certificate valid")
                stage = 3
                guard()
                tls.settimeout(ep.seconds)
                connection = http.client.HTTPConnection(ep.domain or ep.ip, ep.port)
                connection.sock = tls
                # Never use the default HTTPConnection reconnect path or environment proxies.
                connection.auto_open = False
                token = decrypt(ep)
                streaming = bool(body and body.get("stream"))
                accept = "text/event-stream, application/json" if streaming else "application/json"
                headers = {"Host": ep.authority, "Authorization": "Bearer " + token,
                           "Accept": accept, "Connection": "close", "Content-Type": "application/json"}
                operation = "/chat/completions" if body else "/models"
                with deadline(ep.seconds):
                    connection.request("POST" if body else "GET", ep.path + operation,
                                       dump(body).encode() if body else None, headers)
                    with connection.getresponse() as response:
                        status(response.status, bool(body))
                        mime = response.headers.get_content_type()
                        if streaming and mime == "text/event-stream":
                            return read_chat(response, ep.response_model or ep.model, token, progress, guard)
                        if mime != "application/json":
                            raise Failure("Unexpected AI response content type.")
                        payload = response.read(LIMIT + 1)
                    if len(payload) > LIMIT:
                        raise Failure("Response exceeded the size limit.")
                    data = json.loads(payload)
                    if token in dump(data):
                        raise Failure("Sensitive data in provider response.")
                    if not isinstance(data, dict):
                        raise Failure("Unexpected API response format.")
                    return data
    except ssl.SSLCertVerificationError as error:
        raise Failure({10: "Certificate expired.", 62: "Certificate name mismatch.",
                       64: "Certificate IP mismatch."}.get(getattr(error, "verify_code", None), "Certificate chain not trusted.")) from None
    except ssl.SSLError:
        raise Failure("TLS handshake failed.") from None
    except ConnectionRefusedError:
        raise Failure("TCP connection refused.") from None
    except TimeoutError:
        raise Failure(STAGES[stage] + " timed out.") from None
    except (ValueError, RecursionError):
        raise Failure("Invalid JSON or CA file.") from None
    except (OSError, http.client.HTTPException):
        raise Failure(STAGES[stage] + " connection failed.") from None


def ask(ep, prompt, record, progress, guard):
    """Make one chat request and return the complete message text. Never retried here."""
    body = {"model": ep.model, "stream": True, "stream_options": {"include_usage": True}, "messages": [
        {"role": "system", "content": prompt},
        {"role": "user", "content": dump(record)},
    ]}
    if ep.reasoning_effort:
        body["reasoning_effort"] = ep.reasoning_effort
    calls = getattr(progress, "calls", None)
    if isinstance(calls, list):
        calls.append(None)
    data = request(ep, body, progress, guard)
    usage = data.get("usage")
    if isinstance(calls, list) and isinstance(usage, dict):
        pair = [usage.get(k) for k in ("prompt_tokens", "completion_tokens")]
        if all(type(x) is int and 0 <= x < 10**9 for x in pair):
            calls[-1] = pair
    progress(3, "Chat API accepted request")
    try:
        if data.get("model") != (ep.response_model or ep.model):
            raise Failure("Response model does not match the configured ID.")
        choice = data["choices"][0]
        if choice.get("finish_reason") not in (None, "stop"):
            raise Failure("Model stopped before producing a complete draft.")
        message = choice["message"]
        if message.get("tool_calls") or message.get("function_call") or message.get("refusal"):
            raise Failure("Unexpected tool call.")
        return message["content"]
    except (KeyError, IndexError, TypeError, AttributeError):
        raise Failure("Invalid chat response format.") from None


def execute(ep, prompt, record, progress, guard):
    if record is None:
        data = request(ep, None, progress, guard)
        if not isinstance(data.get("data"), list):
            raise Failure("Expected a model list. Check the API base path.")
        if not any(isinstance(m, dict) and m.get("id") == ep.model for m in data["data"]):
            raise Failure("Model ID missing from the list. Verify its exact name.")
        progress(3, "Model listed. Run a sample to verify generation.")
        return {}
    for attempt in range(2):
        content = ask(ep, prompt, record, progress, guard)
        try:
            result = validate(content, record)
            if prompt.strip() == DEFAULT_PROMPT and "analysis_fa" in result:
                sections = [result[k] for k in FIELDS[1:4]] + result["actions_fa"] + result["uncertainties_fa"]
                if (len(result["actions_fa"]) != 1 or len(result["analysis_fa"].split()) > 120
                        or len(" ".join(sections).split()) > 160 or len(result["evidence_ids"]) != 5):
                    raise InvalidOutput("Default editorial limits exceeded. Review the draft.")
        except (KeyError, IndexError, TypeError, AttributeError):
            raise Failure("Invalid chat response format.") from None
        except InvalidOutput:
            if attempt:
                raise
            continue
        progress(4, "Persian draft validated" + (" on retry" if attempt else ""))
        return result

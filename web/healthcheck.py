"""Check the real app without loading the dashboard or requiring external DNS."""
from http.client import HTTPConnection
from os import environ
from urllib.parse import urlsplit

origin = urlsplit(environ["OPENCVE_WEB_BASE_URL"])
server = HTTPConnection("127.0.0.1", 8000, timeout=7)
server.request("GET", "/login/", headers={"Host": origin.netloc, "X-Forwarded-Proto": origin.scheme})
response = server.getresponse()
if response.status != 200 or b"nw-login" not in response.read():
    raise SystemExit(1)

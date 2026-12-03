"""Bounded HTTP scenarios against numeric loopback only; no external targets."""
import json
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from .app import LAB_PASSWORD, LAB_USERNAME


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(port, path, payload=None):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid laboratory port")
    if path not in ("/login", "/api/status", "/api/events"):
        raise ValueError("Unknown laboratory endpoint")
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request("http://127.0.0.1:{}{}".format(port, path), data=body,
                      headers={"Content-Type": "application/json"})
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(request, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def run_scenario(port, attempts=6, delay=0.15):
    if not 1 <= attempts <= 20 or not 0.1 <= delay <= 5:
        raise ValueError("Use 1-20 attempts with a delay of 0.1-5 seconds.")
    cases = [("normal_login", LAB_PASSWORD)]
    cases += [("wrong_password_{}".format(i + 1), "wrong-lab-password-{}".format(i)) for i in range(attempts)]
    cases += [("valid_credentials_after_attempts", LAB_PASSWORD)]
    results = []
    for label, password in cases:
        code, _ = request_json(port, "/login", dict(username=LAB_USERNAME, password=password))
        results.append(dict(step=label, http_status=code))
        time.sleep(delay)
    return results

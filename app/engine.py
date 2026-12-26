"""Local-only security assessment engine for the supplied synthetic lab."""
from __future__ import annotations

import csv
import io
import json
import re
import socket
import uuid
from dataclasses import dataclass
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlparse

import requests

TIMEOUT = 5
USER_AGENT = "Local-Security-Assessment-Engine/1.0"
SCANS = {}


class ScanConfigurationError(ValueError):
    pass


def validate_origin(origin: str) -> str:
    """Accept only HTTP loopback origins; reject credentials, paths and other hosts."""
    if not isinstance(origin, str) or not origin.strip():
        raise ScanConfigurationError("A target origin is required.")
    p = urlparse(origin.strip())
    if p.scheme != "http" or not p.hostname:
        raise ScanConfigurationError("Only http:// loopback origins are permitted.")
    if p.username or p.password or p.path not in ("", "/") or p.query or p.fragment:
        raise ScanConfigurationError("Target must be an origin only, without credentials or paths.")
    host = p.hostname.lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ScanConfigurationError("Only the supplied local loopback lab may be assessed.")
    try:
        if not ip_is_loopback(host):
            raise ScanConfigurationError("Target is not a loopback address.")
    except OSError as exc:
        raise ScanConfigurationError("Could not validate target host.") from exc
    port = p.port or 80
    return f"http://{host}:{port}"


def ip_is_loopback(host: str) -> bool:
    if host == "localhost":
        return all(ipaddress_is_loopback(x[4][0]) for x in socket.getaddrinfo(host, None))
    return ipaddress_is_loopback(host)


def ipaddress_is_loopback(value: str) -> bool:
    import ipaddress
    return ipaddress.ip_address(value.split("%")[0]).is_loopback


class SafeClient:
    """Requests client that checks the origin before every request and redirect."""
    def __init__(self, origin: str, session=None):
        self.origin = validate_origin(origin)
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": USER_AGENT})

    def request(self, method: str, path: str, **kwargs):
        follow_redirects = kwargs.pop("follow_redirects", True)
        if not path.startswith("/"):
            raise ScanConfigurationError("Resource paths must begin with '/'.")
        url = urljoin(self.origin + "/", path.lstrip("/"))
        for _ in range(6):
            self._assert_same_origin(url)
            response = self.session.request(
                method, url, timeout=TIMEOUT, allow_redirects=False, **kwargs
            )
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                if not location:
                    return response
                next_url = urljoin(response.url, location)
                self._assert_same_origin(next_url)
                if not follow_redirects:
                    return response
                url = next_url
                continue
            return response
        raise requests.TooManyRedirects("Redirect limit exceeded")

    def _assert_same_origin(self, url: str):
        p = urlparse(url)
        base = urlparse(self.origin)
        if (p.scheme, p.hostname, p.port or 80) != (
            base.scheme, base.hostname, base.port or 80
        ):
            raise ScanConfigurationError("Request or redirect left the authorized origin.")
        if p.username or p.password:
            raise ScanConfigurationError("Credentials in request URLs are not permitted.")


DEFAULTS = {
    "catalog": "/catalog",
    "profile": "/private/profile",
    "admin": "/admin",
    "diagnostics": "/diagnostics",
    "whoami": "/whoami",
    "login": "/login",
}

CHECK_META = {
    "WEB-001": ("Framing protection", "medium"),
    "WEB-002": ("MIME sniffing protection", "low"),
    "WEB-003": ("Session cookie HttpOnly", "medium"),
    "WEB-004": ("Session cookie SameSite", "medium"),
    "WEB-005": ("Authentication enforcement", "high"),
    "WEB-006": ("Role enforcement", "high"),
    "WEB-007": ("Sensitive response caching", "medium"),
    "WEB-008": ("Diagnostic disclosure", "high"),
}


def result(check_id, resource, context, status, evidence="", explanation="", remediation=""):
    title, severity = CHECK_META[check_id]
    item = {
        "check_id": check_id,
        "title": title,
        "resource": resource,
        "auth_context": context,
        "status": status,
        "evidence": str(evidence or "")[:1000],
        "explanation": explanation,
        "remediation": remediation if status == "fail" else "",
    }
    if status == "fail":
        item["severity"] = severity
        item["rationale"] = explanation
    return item


def _cookie_attributes(response, cookie_name):
    raw = response.headers.get("Set-Cookie", "")
    parsed = SimpleCookie()
    try:
        parsed.load(raw)
    except Exception:
        return {}
    morsel = parsed.get(cookie_name)
    if not morsel:
        return {}
    attrs = {"samesite": morsel["samesite"], "httponly": bool(morsel["httponly"])}
    return attrs


def _login(client, settings, username, password):
    form = {
        settings.get("username_field", "username"): username,
        settings.get("password_field", "password"): password,
    }
    response = client.request(
        "POST", settings.get("path", DEFAULTS["login"]),
        data=form, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    try:
        body = response.json()
    except Exception:
        body = {}
    if response.status_code != 200 or body.get("authenticated") is not True:
        return False, response
    verify_path = settings.get("verification_path", DEFAULTS["whoami"])
    verify = client.request("GET", verify_path)
    return verify.status_code == 200, response


def _has_debug_trace(response):
    try:
        data = response.json()
        def walk(value):
            if isinstance(value, dict):
                return any(k.lower() == "debug_trace" or walk(v) for k, v in value.items())
            if isinstance(value, list):
                return any(walk(v) for v in value)
            return False
        return walk(data)
    except Exception:
        return bool(re.search(r'["\']debug_trace["\']\s*:', response.text, re.I))


def run_scan(config):
    origin = validate_origin(config.get("target_origin", ""))
    mode = config.get("mode", "full")
    if mode not in {"public", "full"}:
        raise ScanConfigurationError("Mode must be 'public' or 'full'.")
    paths = dict(DEFAULTS)
    paths.update(config.get("resources") or {})
    if not all(isinstance(v, str) and v.startswith("/") for v in paths.values()):
        raise ScanConfigurationError("All resource paths must start with '/'.")
    login_cfg = config.get("login") or {}
    if mode == "full":
        for key in ("username", "password"):
            if not isinstance(login_cfg.get(key), str) or not login_cfg[key]:
                raise ScanConfigurationError(f"Login {key} is required for a full scan.")

    scan_id = str(uuid.uuid4())
    output = {"scan_id": scan_id, "status": "failed", "results": []}
    errors = []

    def add_error(check_id, resource, context, exc):
        output["results"].append(result(
            check_id, resource, context, "error", "",
            f"Technical request failure: {type(exc).__name__}.",
            ""
        ))
        errors.append(check_id)

    public = SafeClient(origin)
    # WEB-001 and WEB-002
    try:
        r = public.request("GET", paths["catalog"])
        csp = r.headers.get("Content-Security-Policy", "")
        xfo = r.headers.get("X-Frame-Options", "")
        frame_ok = bool(re.search(r"frame-ancestors\s+(?:'none'|'self'|[^;]+)", csp, re.I)) or \
                    xfo.strip().upper() in {"DENY", "SAMEORIGIN"}
        evidence = f"Content-Security-Policy: {csp or '(absent)'}; X-Frame-Options: {xfo or '(absent)'}"
        output["results"].append(result(
            "WEB-001", paths["catalog"], "public",
            "pass" if frame_ok else "fail", evidence,
            "An enforced frame-ancestors directive or X-Frame-Options DENY/SAMEORIGIN was observed."
            if frame_ok else "No accepted framing restriction was observed. This header check does not prove every framing scenario is safe.",
            "Set Content-Security-Policy frame-ancestors to 'none' or an appropriate trusted origin, or set X-Frame-Options to DENY/SAMEORIGIN."
        ))
        nosniff = r.headers.get("X-Content-Type-Options", "")
        ok = nosniff.strip().lower() == "nosniff"
        output["results"].append(result(
            "WEB-002", paths["catalog"], "public", "pass" if ok else "fail",
            nosniff or "(absent)",
            "X-Content-Type-Options is nosniff." if ok else "The required nosniff value is absent or different.",
            "Return X-Content-Type-Options: nosniff."
        ))
    except Exception as exc:
        add_error("WEB-001", paths["catalog"], "public", exc)
        add_error("WEB-002", paths["catalog"], "public", exc)

    # WEB-005: unauthenticated access must be denied
    try:
        r = public.request("GET", paths["profile"], follow_redirects=False)
        location = r.headers.get("Location", "")
        denied = r.status_code in (401, 403) or (
            r.status_code in (301, 302, 303, 307, 308)
            and paths["login"] in location
        )
        if denied:
            status, explanation = "pass", "The unauthenticated request was denied or redirected to the configured login path."
        elif r.status_code == 200:
            status, explanation = "fail", "The protected profile endpoint returned HTTP 200 without a session."
        else:
            status, explanation = "inconclusive", "The response did not establish either access denial or disclosure."
        output["results"].append(result(
            "WEB-005", paths["profile"], "public", status,
            f"HTTP {r.status_code}; Location: {location or '(absent)'}",
            explanation,
            "Require a valid authenticated session before returning the protected profile."
        ))
    except Exception as exc:
        add_error("WEB-005", paths["profile"], "public", exc)

    # WEB-008
    try:
        r = public.request("GET", paths["diagnostics"])
        disclosed = _has_debug_trace(r)
        output["results"].append(result(
            "WEB-008", paths["diagnostics"], "public",
            "fail" if disclosed else "pass",
            f"HTTP {r.status_code}; debug_trace {'present' if disclosed else 'not observed'}",
            "The synthetic debug_trace field was present." if disclosed else
            "The synthetic debug_trace field was not observed. HTTP 500 alone is not evidence of diagnostic disclosure.",
            "Disable debug output and return a generic error response without internal trace data."
        ))
    except Exception as exc:
        add_error("WEB-008", paths["diagnostics"], "public", exc)

    if mode == "full":
        # Separate analyst and admin sessions. The analyst is used for cookie/cache checks.
        analyst = SafeClient(origin)
        try:
            logged_in, login_response = _login(analyst, login_cfg,
                                                login_cfg["username"], login_cfg["password"])
            if logged_in:
                cookie_name = login_cfg.get("session_cookie", "lab_session")
                attrs = _cookie_attributes(login_response, cookie_name)
                if cookie_name not in analyst.session.cookies:
                    attrs = {}
                if not attrs:
                    output["results"].append(result(
                        "WEB-003", paths["login"], "analyst", "inconclusive", "",
                        "Login was verified, but the configured session cookie attributes could not be read.",
                    ))
                    output["results"].append(result(
                        "WEB-004", paths["login"], "analyst", "inconclusive", "",
                        "Login was verified, but the configured session cookie attributes could not be read.",
                    ))
                else:
                    output["results"].append(result(
                        "WEB-003", paths["login"], "analyst",
                        "pass" if attrs.get("httponly") else "fail",
                        f"{cookie_name}; HttpOnly={attrs.get('httponly')}",
                        "The configured session cookie has HttpOnly." if attrs.get("httponly") else
                        "The configured session cookie does not declare HttpOnly.",
                        "Set HttpOnly on the session cookie."
                    ))
                    same = attrs.get("samesite", "").lower()
                    good = same in {"lax", "strict"}
                    output["results"].append(result(
                        "WEB-004", paths["login"], "analyst",
                        "pass" if good else "fail",
                        f"{cookie_name}; SameSite={same or '(absent)'}",
                        "The cookie explicitly declares SameSite=Lax or Strict." if good else
                        "The cookie does not explicitly declare the required SameSite=Lax or Strict policy. SameSite is not a substitute for CSRF protections.",
                        "Set SameSite=Lax or SameSite=Strict according to the application's cross-site requirements."
                    ))
                try:
                    profile = analyst.request("GET", paths["profile"])
                    cc = profile.headers.get("Cache-Control", "")
                    no_store = bool(re.search(r"(?:^|,)\s*no-store(?:\s*(?:,|$))", cc, re.I))
                    output["results"].append(result(
                        "WEB-007", paths["profile"], "analyst",
                        "pass" if no_store else "fail", cc or "(absent)",
                        "Authenticated profile response includes Cache-Control: no-store." if no_store else
                        "Authenticated profile response does not include Cache-Control: no-store.",
                        "Return Cache-Control: no-store for sensitive authenticated responses."
                    ))
                except Exception as exc:
                    add_error("WEB-007", paths["profile"], "analyst", exc)
            else:
                for cid, resource in (("WEB-003", paths["login"]), ("WEB-004", paths["login"]),
                                      ("WEB-007", paths["profile"])):
                    output["results"].append(result(
                        cid, resource, "analyst", "inconclusive", "",
                        "Analyst login could not be verified; authenticated evidence is unavailable."
                    ))
        except Exception as exc:
            for cid, resource in (("WEB-003", paths["login"]), ("WEB-004", paths["login"]),
                                  ("WEB-007", paths["profile"])):
                add_error(cid, resource, "analyst", exc)

        try:
            admin = SafeClient(origin)
            admin_ok, _ = _login(admin, login_cfg,
                                 login_cfg.get("admin_username", "admin"),
                                 login_cfg.get("admin_password", "admin-lab"))
            if not admin_ok:
                output["results"].append(result(
                    "WEB-006", paths["admin"], "admin", "inconclusive", "",
                    "Administrator login could not be verified; role enforcement cannot be assessed."
                ))
            else:
                admin_record = admin.request("GET", paths["admin"])
                if admin_record.status_code != 200:
                    output["results"].append(result(
                        "WEB-006", paths["admin"], "admin", "inconclusive",
                        f"Administrator received HTTP {admin_record.status_code}.",
                        "Administrator access to the synthetic record was not verified."
                    ))
                else:
                    analyst_role = SafeClient(origin)
                    analyst_ok, _ = _login(
                        analyst_role, login_cfg,
                        login_cfg.get("username", "analyst"),
                        login_cfg.get("password", "")
                    )
                    if not analyst_ok:
                        status, evidence, explanation = "inconclusive", "", "Analyst login could not be verified."
                    else:
                        analyst_record = analyst_role.request("GET", paths["admin"])
                        if analyst_record.status_code == 200:
                            status = "fail"
                            evidence = f"Admin HTTP 200; analyst HTTP {analyst_record.status_code}"
                            explanation = "The analyst session also received HTTP 200 from the administrator-only resource."
                        elif analyst_record.status_code in (401, 403):
                            status = "pass"
                            evidence = f"Admin HTTP 200; analyst HTTP {analyst_record.status_code}"
                            explanation = "Administrator access was verified and analyst access was denied."
                        else:
                            status = "inconclusive"
                            evidence = f"Admin HTTP 200; analyst HTTP {analyst_record.status_code}"
                            explanation = "The analyst response did not establish either access or denial."
                    output["results"].append(result(
                        "WEB-006", paths["admin"], "admin", status, evidence, explanation,
                        "Enforce server-side role authorization so only administrators can access this resource."
                    ))
        except Exception as exc:
            add_error("WEB-006", paths["admin"], "admin", exc)

    statuses = [x["status"] for x in output["results"]]
    if not statuses or all(s == "error" for s in statuses):
        output["status"] = "failed"
    elif any(s in {"error", "inconclusive", "not_applicable"} for s in statuses):
        output["status"] = "partial"
    else:
        output["status"] = "completed"
    SCANS[scan_id] = output
    return output


def html_report(scan):
    # Escape every value by using Jinja in the report template.
    from flask import render_template
    return render_template("report.html", scan=scan)


def csv_report(scan):
    out = io.StringIO()
    fields = ["check_id", "title", "resource", "auth_context", "status",
              "evidence", "explanation", "severity", "rationale", "remediation"]
    writer = csv.DictWriter(out, fieldnames=fields)
    writer.writeheader()
    for item in scan["results"]:
        safe = {}
        for field in fields:
            value = str(item.get(field, "") or "")
            # Prevent spreadsheet formula injection.
            if value.lstrip().startswith(("=", "+", "-", "@")):
                value = "'" + value
            safe[field] = value
        writer.writerow(safe)
    return out.getvalue()

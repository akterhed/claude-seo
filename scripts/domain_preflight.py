#!/usr/bin/env python3
"""
Preflight check for an SEO audit: does the domain exist, does the site answer,
and is the site present in Google Search Console and Google Analytics 4?

Run this before any crawl or subagent. When ``proceed`` is false the domain
does not resolve in DNS (or the site sends no HTTP response at all), and the
audit must stop instead of spending minutes on timeouts.

Google presence is checked with the credentials ``google_auth.py`` already
manages (OAuth token, service account or gcloud ADC). It lists the Search
Console properties and the GA4 web data streams that account can see, and
reports the ones that belong to the audited host. "Not found" therefore means
"not found among the properties this Google account can access".

Usage:
    python domain_preflight.py https://example.com --json
    python domain_preflight.py example.com --skip-google

Exit codes:
    0  domain exists and the site answers: the audit may proceed
    2  domain does not exist or the site does not answer: stop the audit
    1  invalid input
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from url_safety import URLSafetyError, safe_requests_get, validate_url  # noqa: E402

DNS_TIMEOUT_SECONDS = 5.0
HTTP_TIMEOUT_SECONDS = 10
GOOGLE_TIMEOUT_SECONDS = 15
MAX_GA4_PROPERTIES = 300
GSC_SITES_URL = "https://www.googleapis.com/webmasters/v3/sites"
GA4_ADMIN_BASE = "https://analyticsadmin.googleapis.com/v1beta"
GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/webmasters.readonly",
    "https://www.googleapis.com/auth/analytics.readonly",
]


def _host_of(value: str) -> str:
    text = (value or "").strip()
    parsed = urlsplit(text if "://" in text else f"//{text}")
    if not parsed.hostname:
        raise ValueError(f"Invalid domain or URL: {value!r}")
    return parsed.hostname.rstrip(".").lower()


def _bare(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _normalize_url(value: str) -> str:
    text = (value or "").strip()
    if "://" not in text:
        text = f"https://{text}"
    return text


# ---------------------------------------------------------------------------
# DNS and HTTP
# ---------------------------------------------------------------------------

def resolve_host(host: str, timeout: float = DNS_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Resolve ``host``; status is resolved, not_found, timeout or error."""
    def _lookup() -> list[str]:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})

    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_lookup)
    try:
        addresses = future.result(timeout=timeout)
        return {"host": host, "status": "resolved", "addresses": addresses[:8]}
    except TimeoutError:
        return {"host": host, "status": "timeout", "addresses": []}
    except socket.gaierror as exc:
        not_found_codes = {
            getattr(socket, name)
            for name in ("EAI_NONAME", "EAI_NODATA")
            if hasattr(socket, name)
        }
        status = "not_found" if exc.errno in not_found_codes else "error"
        return {"host": host, "status": status, "addresses": [], "error": str(exc)}
    except (UnicodeError, OSError) as exc:
        return {"host": host, "status": "error", "addresses": [], "error": str(exc)}
    finally:
        pool.shutdown(wait=False)


def probe_http(url: str, timeout: int = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """GET ``url`` through the SSRF-safe helper and report how the site answered."""
    started = time.monotonic()
    try:
        response = safe_requests_get(url, timeout=timeout, allow_redirects=True, stream=True)
        try:
            return {
                "url": url,
                "reachable": True,
                "status": response.status_code,
                "final_url": response.url,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            }
        finally:
            response.close()
    except URLSafetyError as exc:
        return {"url": url, "reachable": False, "error": f"url_safety: {exc}"}
    except Exception as exc:  # requests errors: timeouts, TLS, refused
        return {"url": url, "reachable": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


# ---------------------------------------------------------------------------
# Google Search Console / GA4 presence
# ---------------------------------------------------------------------------

def _gsc_property_matches(site_url: str, host: str) -> bool:
    """True when a GSC property covers ``host`` (www and apex count as one site)."""
    if site_url.startswith("sc-domain:"):
        domain = site_url[len("sc-domain:"):].strip().rstrip(".").lower()
        return host == domain or host.endswith("." + domain)
    try:
        return _bare(_host_of(site_url)) == _bare(host)
    except ValueError:
        return False


def match_gsc_sites(sites: list[dict], host: str) -> list[dict]:
    """Return the GSC site entries that cover ``host``."""
    matches = []
    for entry in sites:
        site_url = str(entry.get("siteUrl") or "")
        if site_url and _gsc_property_matches(site_url, host):
            permission = entry.get("permissionLevel")
            matches.append({
                "property": site_url,
                "permission": permission,
                "verified": permission != "siteUnverifiedUser",
            })
    return matches


def match_ga4_streams(streams: list[dict], host: str) -> list[dict]:
    """Return GA4 web streams whose default URI is ``host`` (www-insensitive)."""
    matches = []
    for stream in streams:
        uri = str(stream.get("defaultUri") or "")
        try:
            stream_host = _host_of(uri)
        except ValueError:
            continue
        if _bare(stream_host) == _bare(host):
            matches.append(stream)
    return matches


def _google_session():
    """Return (AuthorizedSession, method) or (None, reason)."""
    try:
        from google.auth.transport.requests import AuthorizedSession
        import google_auth
    except ImportError as exc:
        return None, f"google-auth not installed ({exc})"
    status = google_auth.check_credentials("gsc")
    if not status.get("available"):
        return None, status.get("error") or "no Google credentials configured"
    try:
        credentials = google_auth.get_oauth_credentials(GOOGLE_SCOPES)
    except Exception as exc:
        return None, f"could not load Google credentials: {exc}"
    if credentials is None:
        return None, "no Google credentials configured"
    return AuthorizedSession(credentials), status.get("method")


def _configured_property(service: str, host: str) -> Optional[str]:
    try:
        import google_auth
        from google_properties import resolve_site_property
        return resolve_site_property(google_auth.load_config(), service, host)
    except Exception:
        return None


def check_gsc(session, host: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "error",
        "properties": [],
        "configured_property": _configured_property("gsc", host),
    }
    try:
        response = session.get(GSC_SITES_URL, timeout=GOOGLE_TIMEOUT_SECONDS)
        if response.status_code in (401, 403):
            result["status"] = "no_access"
            result["error"] = f"HTTP {response.status_code}: Search Console API refused the credentials"
            return result
        response.raise_for_status()
        matches = match_gsc_sites(response.json().get("siteEntry") or [], host)
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result
    result["properties"] = matches
    result["status"] = "found" if any(m["verified"] for m in matches) else (
        "unverified" if matches else "not_found"
    )
    return result


def _ga4_properties(session) -> list[dict]:
    properties: list[dict] = []
    page_token = None
    while len(properties) < MAX_GA4_PROPERTIES:
        params = {"pageSize": 200}
        if page_token:
            params["pageToken"] = page_token
        response = session.get(
            f"{GA4_ADMIN_BASE}/accountSummaries", params=params, timeout=GOOGLE_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()
        for account in data.get("accountSummaries") or []:
            for prop in account.get("propertySummaries") or []:
                properties.append({
                    "property": prop.get("property"),
                    "display_name": prop.get("displayName"),
                    "account": account.get("displayName"),
                })
        page_token = data.get("nextPageToken")
        if not page_token:
            break
    return properties[:MAX_GA4_PROPERTIES]


def _ga4_web_streams(session, property_name: str) -> list[dict]:
    response = session.get(
        f"{GA4_ADMIN_BASE}/{property_name}/dataStreams",
        params={"pageSize": 200},
        timeout=GOOGLE_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    streams = []
    for stream in response.json().get("dataStreams") or []:
        if stream.get("type") != "WEB_DATA_STREAM":
            continue
        web = stream.get("webStreamData") or {}
        streams.append({
            "stream": stream.get("name"),
            "display_name": stream.get("displayName"),
            "defaultUri": web.get("defaultUri"),
            "measurement_id": web.get("measurementId"),
        })
    return streams


def check_ga4(session, host: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "error",
        "properties": [],
        "configured_property": _configured_property("ga4", host),
    }
    try:
        properties = _ga4_properties(session)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code in (401, 403):
            result["status"] = "no_access"
            result["error"] = (
                f"HTTP {status_code}: Analytics Admin API refused the credentials "
                "(enable the Google Analytics Admin API and the analytics.readonly scope)"
            )
        else:
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result

    result["properties_scanned"] = len(properties)
    if len(properties) >= MAX_GA4_PROPERTIES:
        result["note"] = f"Only the first {MAX_GA4_PROPERTIES} GA4 properties were scanned."

    def _streams_for(prop: dict) -> tuple[dict, list[dict], Optional[str]]:
        try:
            return prop, _ga4_web_streams(session, prop["property"]), None
        except Exception as exc:
            return prop, [], f"{type(exc).__name__}: {exc}"[:200]

    errors = 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        for prop, streams, err in pool.map(_streams_for, properties):
            if err:
                errors += 1
                continue
            for stream in match_ga4_streams(streams, host):
                result["properties"].append({
                    "property": prop["property"],
                    "property_id": str(prop["property"] or "").split("/")[-1],
                    "display_name": prop["display_name"],
                    "account": prop["account"],
                    "stream_uri": stream["defaultUri"],
                    "measurement_id": stream["measurement_id"],
                })
    if errors:
        result["stream_errors"] = errors
    result["status"] = "found" if result["properties"] else "not_found"
    return result


def check_google(host: str) -> dict[str, Any]:
    session, method = _google_session()
    if session is None:
        reason = method
        return {
            "credentials": "not_configured",
            "reason": reason,
            "gsc": {"status": "not_checked"},
            "ga4": {"status": "not_checked"},
        }
    with ThreadPoolExecutor(max_workers=2) as pool:
        gsc_future = pool.submit(check_gsc, session, host)
        ga4_future = pool.submit(check_ga4, session, host)
        return {
            "credentials": method,
            "gsc": gsc_future.result(),
            "ga4": ga4_future.result(),
        }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def preflight(target: str, *, check_google_presence: bool = True) -> dict[str, Any]:
    url = _normalize_url(target)
    if not validate_url(url):
        raise ValueError(f"Unsafe or invalid URL: {target!r}")
    host = _host_of(url)
    alternate = _bare(host) if host.startswith("www.") else f"www.{host}"

    google_pool = ThreadPoolExecutor(max_workers=1)
    google_future = (
        google_pool.submit(check_google, host) if check_google_presence else None
    )
    try:
        dns = resolve_host(host)
        alt_dns = resolve_host(alternate) if dns["status"] != "resolved" else None

        http: Optional[dict[str, Any]] = None
        if dns["status"] == "resolved":
            http = probe_http(url)
            if not http["reachable"] and url.startswith("https://"):
                fallback = probe_http("http://" + url[len("https://"):])
                if fallback["reachable"]:
                    fallback["https_failed"] = http.get("error")
                    http = fallback

        if dns["status"] == "resolved" and http and http["reachable"]:
            verdict, proceed = "ok", True
            message = f"{host} exists and answered with HTTP {http['status']}."
        elif dns["status"] == "resolved":
            verdict, proceed = "unreachable", False
            message = f"{host} exists in DNS but the website did not answer ({http and http.get('error')})."
        elif dns["status"] == "not_found":
            verdict, proceed = "domain_not_found", False
            message = f"{host} does not exist: DNS has no record for it."
        else:
            verdict, proceed = "dns_error", False
            message = f"DNS lookup for {host} failed ({dns['status']}); existence could not be confirmed."
        if not proceed and alt_dns and alt_dns["status"] == "resolved":
            message += f" {alternate} does resolve: did you mean https://{alternate}/ ?"

        result: dict[str, Any] = {
            "input": target,
            "url": url,
            "host": host,
            "proceed": proceed,
            "verdict": verdict,
            "message": message,
            "dns": dns,
        }
        if alt_dns:
            result["alternate_dns"] = alt_dns
        if http:
            result["http"] = http
        if google_future is not None:
            result["google"] = google_future.result()
        return result
    finally:
        google_pool.shutdown(wait=False)


_STATUS_SV = {
    "found": "JA",
    "unverified": "finns men ej verifierad",
    "not_found": "NEJ (inte bland kontots egendomar)",
    "no_access": "ingen åtkomst",
    "not_checked": "ej kontrollerad (inga Google-uppgifter)",
    "error": "fel vid kontroll",
}


def _print_human(result: dict[str, Any]) -> None:
    print(("OK: " if result["proceed"] else "STOPP: ") + result["message"])
    google = result.get("google")
    if not google:
        return
    for key, label in (("gsc", "Search Console"), ("ga4", "Google Analytics 4")):
        block = google.get(key) or {}
        print(f"  {label}: {_STATUS_SV.get(block.get('status'), block.get('status'))}")
        for prop in block.get("properties") or []:
            print(f"    - {prop.get('property')} {prop.get('display_name') or prop.get('permission') or ''}".rstrip())
        if block.get("error"):
            print(f"    ({block['error']})")
    if google.get("reason"):
        print(f"  ({google['reason']})")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Preflight before an SEO audit: domain exists, site answers, GSC/GA4 presence"
    )
    parser.add_argument("url", help="Domain or URL to audit")
    parser.add_argument("--skip-google", action="store_true", help="Do not check GSC/GA4 presence")
    parser.add_argument("--json", "-j", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        result = preflight(args.url, check_google_presence=not args.skip_google)
    except ValueError as exc:
        if args.json:
            print(json.dumps({"proceed": False, "verdict": "invalid_input", "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        _print_human(result)
    return 0 if result["proceed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

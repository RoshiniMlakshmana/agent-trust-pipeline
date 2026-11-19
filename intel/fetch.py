"""Fetching, with a strict policy: https only, a per-source host allowlist (checked again on every
redirect), no credentials in URLs, no compression, a size cap and a timeout. Error messages never
include response content."""
from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlsplit

DEFAULT_MAX_BYTES = 32 * 1024 * 1024
USER_AGENT = "agent-trust-pipeline-intel/0.1"


class FetchError(Exception):
    pass


def check_url(url: str, allowed_hosts) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or "@" in parts.netloc:
        raise FetchError("only plain https URLs are fetched")
    if parts.port not in (None, 443):
        raise FetchError("unexpected port")
    if host not in [h.lower() for h in allowed_hosts]:
        raise FetchError("host is not on this source's allowlist")


def read_limited(stream, max_bytes: int) -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise FetchError("response is larger than the size cap")
    return data


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts):
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def make_fetcher(allowed_hosts, *, max_bytes: int = DEFAULT_MAX_BYTES, timeout: float = 30.0):
    """-> fetch(url) -> bytes. Only the listed hosts, https, no cookies, no proxies by default."""
    opener = urllib.request.build_opener(_CheckedRedirects(list(allowed_hosts)))

    def fetch(url: str) -> bytes:
        check_url(url, allowed_hosts)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                   "Accept-Encoding": "identity"})
        try:
            with opener.open(req, timeout=timeout) as resp:
                return read_limited(resp, max_bytes)
        except FetchError:
            raise
        except urllib.error.HTTPError as exc:
            raise FetchError(f"HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise FetchError(f"request failed ({type(exc).__name__})") from None

    return fetch

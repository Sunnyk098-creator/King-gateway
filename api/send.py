import hashlib
import json
import logging
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

UPSTREAM_TIMEOUT_SECONDS = 15
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 10
FINGERPRINT_DUPLICATE_TTL_SECONDS = 60
IDEMPOTENCY_TTL_SECONDS = 300
MAX_AMOUNT = 1000000
MAX_COMMENT_LENGTH = 200
MAX_BODY_BYTES = 16384

PAYTM_REGEX = re.compile(r"^\d{6,15}$")
AMOUNT_REGEX = re.compile(r"^(?:0|[1-9]\d*)(?:\.\d{1,2})?$")
CONTROL_CHAR_REGEX = re.compile(r"[\x00-\x1F\x7F]")
IDEMPOTENCY_KEY_REGEX = re.compile(r"^[a-zA-Z0-9_-]{8,128}$")

_state_lock = threading.Lock()
_rate_limit_store = {}
_recent_fingerprints = {}
_recent_idempotency_keys = {}
_in_flight_requests = set()

logger = logging.getLogger("vsv_payment_forwarder")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


class _CountingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_count += 1
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _sanitize_header_value(value, fallback: str) -> str:
    if not value:
        return fallback
    cleaned = str(value).replace("\r", "").replace("\n", "").strip()
    return cleaned or fallback


def _mask_paytm(paytm: str) -> str:
    if len(paytm) <= 4:
        return "*" * len(paytm)
    return ("*" * (len(paytm) - 4)) + paytm[-4:]


def _redact_token_from_cloudflare_html(raw_body: bytes, api_token: str) -> bytes:
    if not raw_body or not api_token:
        return raw_body
    variants = {
        api_token.encode("utf-8"),
        quote_plus(api_token).encode("utf-8"),
        quote(api_token, safe="").encode("utf-8"),
    }
    redacted = raw_body
    for secret in variants:
        if secret:
            redacted = redacted.replace(secret, b"[REDACTED]")
    return redacted


def _get_client_ip(headers, client_address) -> str:
    forwarded = str(headers.get("X-Forwarded-For") or "")
    if forwarded.strip():
        return forwarded.split(",")[0].strip()
    real_ip = str(headers.get("X-Real-IP") or "")
    if real_ip.strip():
        return real_ip.strip()
    if isinstance(client_address, (tuple, list)) and len(client_address) > 0:
        return str(client_address[0])
    return "unknown"


def _prune_store(store: dict, now: float) -> None:
    expired_keys = [key for key, expires_at in store.items() if expires_at <= now]
    for key in expired_keys:
        store.pop(key, None)


def _check_rate_limit(client_ip: str, now: float) -> dict:
    window_start = now - RATE_LIMIT_WINDOW_SECONDS

    for ip in list(_rate_limit_store.keys()):
        active = [ts for ts in _rate_limit_store[ip] if ts > window_start]
        if active:
            _rate_limit_store[ip] = active
        else:
            _rate_limit_store.pop(ip, None)

    timestamps = _rate_limit_store.get(client_ip, [])
    if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
        oldest = timestamps[0]
        retry_after = max(1, math.ceil((oldest + RATE_LIMIT_WINDOW_SECONDS) - now))
        return {
            "allowed": False,
            "remaining": 0,
            "retry_after": retry_after,
        }

    timestamps.append(now)
    _rate_limit_store[client_ip] = timestamps
    return {
        "allowed": True,
        "remaining": max(0, RATE_LIMIT_MAX_REQUESTS - len(timestamps)),
        "retry_after": 0,
    }


def _validate_origin(headers) -> bool:
    origin = headers.get("Origin")
    host = headers.get("Host")
    if not origin or not host:
        return True
    try:
        parsed_origin = urlsplit(str(origin))
        return parsed_origin.netloc == str(host)
    except ValueError:
        return False


def _parse_request_body(raw_body: str, content_type: str) -> tuple:
    trimmed = raw_body.strip()
    if not trimmed:
        return False, "Request body is required."

    ct_lower = str(content_type or "").lower()

    if "application/x-www-form-urlencoded" in ct_lower and not trimmed.startswith("{"):
        parsed_pairs = parse_qsl(raw_body, keep_blank_values=True)
        return True, {key: value for key, value in parsed_pairs}

    try:
        parsed = json.loads(raw_body)
        if isinstance(parsed, dict):
            return True, parsed
        return False, "Request body must be a JSON object."
    except ValueError:
        parsed_pairs = parse_qsl(raw_body, keep_blank_values=True)
        if parsed_pairs:
            return True, {key: value for key, value in parsed_pairs}
        return False, "Invalid request body format."


def _validate_payload(body: dict) -> tuple:
    raw_paytm = body.get("paytm")
    raw_amount = body.get("amount")
    raw_comment = body.get("comment")

    if not isinstance(raw_paytm, (str, int)) or isinstance(raw_paytm, bool):
        return False, 'Parameter "paytm" is required.'
    paytm = str(raw_paytm).strip()
    if not PAYTM_REGEX.match(paytm):
        return False, 'Parameter "paytm" must contain 6 to 15 digits.'

    if not isinstance(raw_amount, (str, int, float)) or isinstance(raw_amount, bool):
        return False, 'Parameter "amount" is required.'
    amount = str(raw_amount).strip()
    if not AMOUNT_REGEX.match(amount):
        return False, 'Parameter "amount" must be a valid positive number with up to 2 decimal places.'

    try:
        numeric_amount = float(amount)
    except ValueError:
        return False, 'Parameter "amount" is not a valid number.'

    if not math.isfinite(numeric_amount) or numeric_amount <= 0 or numeric_amount > MAX_AMOUNT:
        return False, 'Parameter "amount" is out of allowed range.'

    comment = ""
    if raw_comment is not None:
        if not isinstance(raw_comment, str):
            return False, 'Parameter "comment" must be a string.'
        comment = raw_comment.strip()
        if len(comment) > MAX_COMMENT_LENGTH:
            return False, 'Parameter "comment" exceeds maximum allowed length.'
        if CONTROL_CHAR_REGEX.search(comment):
            return False, 'Parameter "comment" contains invalid control characters.'

    return True, {
        "paytm": paytm,
        "amount": amount,
        "comment": comment,
    }


def _create_fingerprint(client_ip: str, paytm: str, amount: str, comment: str) -> str:
    raw = f"{client_ip}|{paytm}|{amount}|{comment}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _build_full_gateway_url(api_url: str, api_token: str, paytm: str, amount: str, comment: str) -> tuple:
    parsed = urlsplit(api_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError("Gateway URL configuration is invalid.")

    existing_params = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key not in ("token", "paytm", "amount", "comment")
    ]
    existing_params.extend([
        ("token", api_token),
        ("paytm", paytm),
        ("amount", amount),
        ("comment", comment),
    ])

    encoded_query = urlencode(existing_params)
    full_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, encoded_query, ""))
    safe_target = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    return full_url, safe_target


def _detect_cloudflare_response(status_code: int, headers, raw_body: bytes) -> bool:
    cf_mitigated = str((headers.get("cf-mitigated") if headers else "") or "").strip().lower()
    if cf_mitigated == "challenge":
        return True

    if status_code not in (403, 503):
        return False

    server_header = str((headers.get("server") if headers else "") or "").lower()
    content_type = str((headers.get("content-type") if headers else "") or "").lower()
    cf_ray = headers.get("cf-ray") if headers else None
    body_preview = raw_body[:4096].decode("utf-8", errors="ignore").lower()

    cf_markers = (
        "<title>just a moment...</title>",
        "attention required! | cloudflare",
        "cf-browser-verification",
        "/cdn-cgi/challenge-platform",
        "enable javascript and cookies to continue",
    )

    if any(marker in body_preview for marker in cf_markers):
        return True

    if "text/html" in content_type and ("cloudflare" in server_header or cf_ray):
        return True

    return False


class handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_common_headers(self, extra_headers=None):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, _sanitize_header_value(value, ""))

    def _send_proxy_error(self, status_code: int, message: str, extra_headers=None):
        payload = json.dumps({"error": message}).encode("utf-8")
        headers = {
            "X-Response-Source": "proxy",
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(payload)),
        }
        if extra_headers:
            headers.update(extra_headers)

        self.send_response(status_code)
        self._send_common_headers(headers)
        self.end_headers()
        self.wfile.write(payload)

    def _method_not_allowed(self):
        self._send_proxy_error(405, "Method not allowed. Use POST.", {"Allow": "POST"})

    def do_GET(self):
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_OPTIONS(self):
        self._method_not_allowed()

    def do_POST(self):
        try:
            self._handle_post()
        except Exception as exc:
            logger.error(
                json.dumps({
                    "event": "unhandled_backend_error",
                    "error_type": exc.__class__.__name__,
                })
            )
            self._send_proxy_error(500, "Internal backend error while processing the request.")

    def _handle_post(self):
        if not _validate_origin(self.headers):
            return self._send_proxy_error(403, "Cross-origin requests are not permitted.")

        now = time.time()
        client_address = getattr(self, "client_address", None)
        client_ip = _get_client_ip(self.headers, client_address)

        with _state_lock:
            rate_limit = _check_rate_limit(client_ip, now)

        rate_headers = {
            "X-RateLimit-Limit": str(RATE_LIMIT_MAX_REQUESTS),
            "X-RateLimit-Remaining": str(rate_limit["remaining"]),
        }

        if not rate_limit["allowed"]:
            rate_headers["Retry-After"] = str(rate_limit["retry_after"])
            return self._send_proxy_error(
                429,
                "Too many requests. Please wait before trying again.",
                rate_headers,
            )

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is not None and str(content_length_raw).strip() != "":
            try:
                content_length = int(str(content_length_raw).strip())
            except (TypeError, ValueError):
                return self._send_proxy_error(400, "Invalid Content-Length header.", rate_headers)

            if content_length <= 0:
                return self._send_proxy_error(400, "Request body is required.", rate_headers)
            if content_length > MAX_BODY_BYTES:
                return self._send_proxy_error(413, "Request body exceeds maximum allowed size.", rate_headers)

            raw_bytes = self.rfile.read(content_length)
        else:
            raw_bytes = self.rfile.read(MAX_BODY_BYTES + 1)
            if not raw_bytes:
                return self._send_proxy_error(400, "Request body is required.", rate_headers)
            if len(raw_bytes) > MAX_BODY_BYTES:
                return self._send_proxy_error(413, "Request body exceeds maximum allowed size.", rate_headers)

        try:
            raw_request_body = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return self._send_proxy_error(400, "Request body must be valid UTF-8.", rate_headers)

        parsed_ok, parsed_data = _parse_request_body(
            raw_request_body,
            self.headers.get("Content-Type") or "",
        )
        if not parsed_ok:
            return self._send_proxy_error(400, parsed_data, rate_headers)

        valid_ok, valid_result = _validate_payload(parsed_data)
        if not valid_ok:
            return self._send_proxy_error(400, valid_result, rate_headers)

        raw_idempotency = str(self.headers.get("X-Idempotency-Key") or "").strip()
        idempotency_key = ""
        if raw_idempotency:
            if not IDEMPOTENCY_KEY_REGEX.match(raw_idempotency):
                return self._send_proxy_error(400, "Invalid X-Idempotency-Key header format.", rate_headers)
            idempotency_key = f"{client_ip}:{raw_idempotency}"

        api_url = (os.environ.get("VSV_API_URL") or "").strip()
        api_token = (os.environ.get("VSV_API_TOKEN") or "").strip()

        if not api_url or not api_token:
            logger.error("Missing VSV_API_URL or VSV_API_TOKEN environment variable.")
            return self._send_proxy_error(
                500,
                "Gateway configuration is incomplete on the server.",
                rate_headers,
            )

        paytm = valid_result["paytm"]
        amount = valid_result["amount"]
        comment = valid_result["comment"]

        try:
            full_gateway_url, safe_target = _build_full_gateway_url(
                api_url,
                api_token,
                paytm,
                amount,
                comment,
            )
        except ValueError:
            logger.error("Invalid VSV_API_URL configuration.")
            return self._send_proxy_error(
                500,
                "Gateway URL configuration is invalid.",
                rate_headers,
            )

        fingerprint = _create_fingerprint(client_ip, paytm, amount, comment)

        with _state_lock:
            _prune_store(_recent_fingerprints, now)
            _prune_store(_recent_idempotency_keys, now)

            is_duplicate = (
                fingerprint in _in_flight_requests
                or fingerprint in _recent_fingerprints
                or (
                    bool(idempotency_key)
                    and (
                        idempotency_key in _in_flight_requests
                        or idempotency_key in _recent_idempotency_keys
                    )
                )
            )
            if is_duplicate:
                return self._send_proxy_error(
                    409,
                    "Duplicate payment request detected. Please wait before submitting the same request again.",
                    rate_headers,
                )

            _in_flight_requests.add(fingerprint)
            _recent_fingerprints[fingerprint] = now + FINGERPRINT_DUPLICATE_TTL_SECONDS
            if idempotency_key:
                _in_flight_requests.add(idempotency_key)
                _recent_idempotency_keys[idempotency_key] = now + IDEMPOTENCY_TTL_SECONDS

        started_at = time.monotonic()
        redirect_handler = _CountingRedirectHandler()
        opener = urllib.request.build_opener(redirect_handler)
        upstream_request = urllib.request.Request(
            full_gateway_url,
            headers={
                "Accept": "application/json, text/plain, */*",
            },
            method="GET",
        )

        try:
            try:
                with opener.open(upstream_request, timeout=UPSTREAM_TIMEOUT_SECONDS) as resp:
                    status_code = resp.getcode() or 200
                    upstream_headers = resp.headers
                    raw_body = resp.read()
            except urllib.error.HTTPError as http_err:
                status_code = http_err.code
                upstream_headers = http_err.headers
                try:
                    raw_body = http_err.read()
                finally:
                    http_err.close()

            elapsed_ms = int((time.monotonic() - started_at) * 1000)
            upstream_content_type = _sanitize_header_value(
                upstream_headers.get("Content-Type") if upstream_headers else "",
                "text/plain; charset=utf-8",
            )
            cloudflare_blocked = _detect_cloudflare_response(status_code, upstream_headers, raw_body)
            cf_ray = str((upstream_headers.get("cf-ray") if upstream_headers else "") or "")

            if cloudflare_blocked:
                raw_body = _redact_token_from_cloudflare_html(raw_body, api_token)

            logger.info(
                json.dumps({
                    "event": "gateway_response",
                    "method": "GET",
                    "target": safe_target,
                    "paytm_masked": _mask_paytm(paytm),
                    "amount": amount,
                    "comment_length": len(comment),
                    "status_code": status_code,
                    "content_type": upstream_content_type.split(";")[0].strip(),
                    "redirects": redirect_handler.redirect_count,
                    "cloudflare_blocked": cloudflare_blocked,
                    "cf_ray": cf_ray,
                    "elapsed_ms": elapsed_ms,
                })
            )

            response_headers = {
                **rate_headers,
                "X-Response-Source": "gateway",
                "X-Upstream-Method": "GET",
                "X-Upstream-Redirects": str(redirect_handler.redirect_count),
                "Content-Type": upstream_content_type,
                "Content-Length": str(len(raw_body)),
            }
            if cloudflare_blocked:
                response_headers["X-Upstream-Blocked"] = "cloudflare"

            self.send_response(status_code)
            self._send_common_headers(response_headers)
            self.end_headers()
            self.wfile.write(raw_body)
        except (TimeoutError, socket.timeout):
            elapsed_ms = int((time.monotonic() - started_at) * 1000)
            logger.error(
                json.dumps({
                    "event": "gateway_timeout",
                    "method": "GET",
                    "target": safe_target,
                    "paytm_masked": _mask_paytm(paytm),
                    "amount": amount,
                    "elapsed_ms": elapsed_ms,
                })
            )
            return self._send_proxy_error(
                504,
                "Upstream payment gateway timed out.",
                rate_headers,
            )
        except urllib.error.URLError as url_err:
            elapsed_ms = int((time.monotonic() - started_at) * 1000)
            is_timeout = isinstance(url_err.reason, (TimeoutError, socket.timeout))
            logger.error(
                json.dumps({
                    "event": "gateway_timeout" if is_timeout else "gateway_network_error",
                    "method": "GET",
                    "target": safe_target,
                    "paytm_masked": _mask_paytm(paytm),
                    "amount": amount,
                    "error_type": url_err.reason.__class__.__name__,
                    "elapsed_ms": elapsed_ms,
                })
            )
            if is_timeout:
                return self._send_proxy_error(
                    504,
                    "Upstream payment gateway timed out.",
                    rate_headers,
                )
            return self._send_proxy_error(
                502,
                "Failed to communicate with upstream payment gateway.",
                rate_headers,
            )
        finally:
            with _state_lock:
                _in_flight_requests.discard(fingerprint)
                if idempotency_key:
                    _in_flight_requests.discard(idempotency_key)

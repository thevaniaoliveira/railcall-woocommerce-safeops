"""RailCall WooCommerce module handlers.

Credentials are read only from RailCall's local vault.  The module accepts a
configurable WooCommerce origin, so its signed sandbox declaration is
necessarily ``network: ["*"]``.  This handler therefore enforces the actual
destination itself: HTTPS/443 only, public DNS addresses only, a pinned
validated address for each connection, fixed API paths, and no redirects.
"""

import base64
import datetime
import decimal
import email.utils
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse


_PROVIDER = "woocommerce-direct"
_PRODUCTS_PATH = "/wp-json/wc/v3/products"
_ORDERS_PATH = "/wp-json/wc/v3/orders"
_TIMEOUT_SECONDS = 15
_MAX_ATTEMPTS = 3
_MAX_REDIRECTS = 2
_MAX_RETRY_DELAY_SECONDS = 5.0
_MAX_RESPONSE_BYTES = 2_000_000
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALLOWED_API_PATH = re.compile(
    r"^/wp-json/wc/v3/(?:products|orders)(?:/[1-9][0-9]*)?$"
)
_SAFE_ORDER_STATUSES = {
    "pending",
    "processing",
    "on-hold",
    "completed",
    "cancelled",
    "failed",
}

_MAX_MATCH_PRODUCTS = 100
_MAX_MATCH_ATTRIBUTES = 20
_MAX_ATTRIBUTE_VALUES = 20
_MAX_INVENTORY_PRODUCTS = 20
_MAX_INVENTORY_ORDER_PAGES = 5
_SALES_ORDER_STATUSES = {"processing", "on-hold", "completed"}


class WooCommerceError(RuntimeError):
    """Operator-readable failure that never includes credentials."""


class WooCommerceUncertainError(WooCommerceError):
    """A write may have reached WooCommerce and must never be retried blindly."""


def _required_text(value, field, maximum):
    if not isinstance(value, str):
        raise WooCommerceError(f"{field} must be a string")
    clean = value.strip()
    if not clean:
        raise WooCommerceError(f"{field} must not be empty")
    if len(clean) > maximum:
        raise WooCommerceError(f"{field} exceeds {maximum} characters")
    return clean


def _optional_text(value, field, maximum):
    if value is None:
        return None
    return _required_text(value, field, maximum)


def _optional_order_status(value):
    status = _optional_text(value, "status", 64)
    if status is not None and not re.fullmatch(r"[a-z0-9_-]+", status):
        raise WooCommerceError("status contains unsupported characters")
    return status


def _safe_write_status(value, field):
    status = _required_text(value, field, 64)
    if status not in _SAFE_ORDER_STATUSES:
        raise WooCommerceError(
            f"{field} must be one of: " + ", ".join(sorted(_SAFE_ORDER_STATUSES))
        )
    return status


def _money_text(value, field):
    clean = _required_text(value, field, 64)
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]{1,6})?", clean):
        raise WooCommerceError(f"{field} must be a non-negative decimal string")
    try:
        amount = decimal.Decimal(clean)
    except decimal.InvalidOperation as exc:
        raise WooCommerceError(f"{field} is not a valid decimal amount") from exc
    if not amount.is_finite() or amount > decimal.Decimal("999999999999.999999"):
        raise WooCommerceError(f"{field} is outside the safe range")
    return clean, amount


def _bounded_integer(value, field, default, minimum, maximum):
    if value is None:
        if default is None:
            raise WooCommerceError(f"{field} is required")
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise WooCommerceError(f"{field} must be an integer")
    if value < minimum or value > maximum:
        raise WooCommerceError(f"{field} must be between {minimum} and {maximum}")
    return value


def _optional_budget(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float, decimal.Decimal)):
        raise WooCommerceError("budget_max must be a number")
    try:
        amount = decimal.Decimal(str(value))
    except decimal.InvalidOperation as exc:
        raise WooCommerceError("budget_max must be a valid finite number") from exc
    if not amount.is_finite() or amount < 0 or amount > decimal.Decimal("1000000"):
        raise WooCommerceError("budget_max must be between 0 and 1000000")
    return amount


def _ip_is_forbidden(address):
    """Return True for every address that is not globally routable."""
    ip = ipaddress.ip_address(address)
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _normalise_hostname(hostname):
    host = str(hostname or "").strip().rstrip(".").lower()
    if not host:
        raise WooCommerceError("WooCommerce base URL must include a hostname")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise WooCommerceError("WooCommerce base URL hostname is invalid") from exc

    if host == "localhost" or host.endswith(".localhost"):
        raise WooCommerceError("WooCommerce base URL must not target localhost")
    if host == "local" or host.endswith(".local"):
        raise WooCommerceError("WooCommerce base URL must not target a .local hostname")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _ip_is_forbidden(literal):
            raise WooCommerceError("WooCommerce base URL must use a public destination")
        return host

    if len(host) > 253 or "." not in host:
        raise WooCommerceError("WooCommerce base URL hostname is not a valid public DNS name")
    labels = host.split(".")
    if any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise WooCommerceError("WooCommerce base URL hostname is invalid")
    return host


def _validate_origin_syntax(base_url):
    """Validate and normalize an HTTPS origin without performing DNS."""
    raw = _required_text(base_url, "WooCommerce base URL", 2048)
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        raise WooCommerceError("WooCommerce base URL is invalid") from exc

    if parsed.scheme.lower() != "https":
        raise WooCommerceError("WooCommerce base URL must use HTTPS")
    if not parsed.netloc:
        raise WooCommerceError("WooCommerce base URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise WooCommerceError("WooCommerce base URL must not contain username or password")
    if parsed.query:
        raise WooCommerceError("WooCommerce base URL must not contain a query string")
    if parsed.fragment:
        raise WooCommerceError("WooCommerce base URL must not contain a fragment")
    if parsed.path not in ("", "/"):
        raise WooCommerceError("WooCommerce base URL must be an origin without a path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise WooCommerceError("WooCommerce base URL port is invalid") from exc
    if port not in (None, 443):
        raise WooCommerceError("WooCommerce base URL must use HTTPS port 443")

    host = _normalise_hostname(parsed.hostname)
    display_host = f"[{host}]" if ":" in host else host
    return {
        "host": host,
        "port": 443,
        "origin": f"https://{display_host}",
    }


def _authorization_value(consumer_key, consumer_secret):
    encoded = base64.b64encode(
        (consumer_key + ":" + consumer_secret).encode("utf-8")
    ).decode("ascii")
    return "Basic " + encoded


def _retry_delay(headers, attempt):
    raw = str(headers.get("Retry-After") or "").strip()
    delay = None
    if raw:
        try:
            delay = float(raw)
        except ValueError:
            try:
                target = email.utils.parsedate_to_datetime(raw)
                if target.tzinfo is None:
                    target = target.replace(tzinfo=datetime.timezone.utc)
                delay = (target - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                delay = None
    if delay is None:
        delay = float(2 ** (attempt - 1))
    return max(0.0, min(delay, _MAX_RETRY_DELAY_SECONDS))


def _status_error(status, resource):
    messages = {
        400: f"WooCommerce rejected the {resource} request parameters (HTTP 400)",
        401: "WooCommerce rejected the saved credentials (HTTP 401)",
        403: "WooCommerce denied access for the saved credentials (HTTP 403)",
        404: f"WooCommerce REST API v3 {resource} resource was not found (HTTP 404)",
        429: "WooCommerce rate limit persisted after bounded retries (HTTP 429)",
    }
    if status in messages:
        return WooCommerceError(messages[status])
    if 500 <= status <= 599:
        return WooCommerceError(
            f"WooCommerce server error persisted after bounded retries (HTTP {status})"
        )
    return WooCommerceError(f"WooCommerce returned unexpected HTTP status {status}")


class CredentialBoundEgress:
    """The module's only network-capable component.

    The authorized origin is read from the RailCall vault, never from command
    inputs.  Every request is restricted to a fixed WooCommerce REST API path,
    resolves the configured hostname once for that request, and dials only an
    IP from that validated set on HTTPS port 443.  TLS still verifies the
    configured hostname, so IP pinning never disables certificate validation.
    """

    __slots__ = ("_host", "_port", "_origin", "_consumer_key", "_consumer_secret")

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        """HTTPS connection that cannot dial outside one resolved IP set."""

        def __init__(self, hostname, port, address, allowed_addresses, timeout):
            normalized = ipaddress.ip_address(address).compressed
            if port != 443 or normalized not in allowed_addresses:
                raise WooCommerceError("Credential-bound egress refused an unauthorized socket destination")
            super().__init__(
                hostname,
                port=port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
            self._validated_address = normalized

        def connect(self):
            raw_socket = socket.create_connection(
                (self._validated_address, self.port),
                self.timeout,
                self.source_address,
            )
            try:
                self.sock = self._context.wrap_socket(
                    raw_socket, server_hostname=self.host
                )
            except Exception:
                raw_socket.close()
                raise

    def __init__(self, credentials):
        if not isinstance(credentials, dict):
            raise WooCommerceError(
                "WooCommerce configuration is missing; configure it in Studio Integrations"
            )
        missing = [
            name
            for name in ("base_url", "consumer_key", "consumer_secret")
            if not isinstance(credentials.get(name), str)
            or not credentials[name].strip()
        ]
        if missing:
            raise WooCommerceError(
                "WooCommerce configuration is incomplete; missing: "
                + ", ".join(missing)
            )
        origin = _validate_origin_syntax(credentials["base_url"])
        self._host = origin["host"]
        self._port = origin["port"]
        self._origin = origin["origin"]
        self._consumer_key = credentials["consumer_key"].strip()
        self._consumer_secret = credentials["consumer_secret"].strip()

    @classmethod
    def from_vault(cls):
        helpers = __rc_helpers__  # noqa: F821 - injected by the station loader
        credentials = helpers["vault_get"](_PROVIDER)
        return cls(credentials)

    @property
    def origin(self):
        return self._origin

    def _request_target(self, path, query=None):
        if not isinstance(path, str):
            raise WooCommerceError("WooCommerce API path must be a string")
        try:
            parsed = urllib.parse.urlsplit(path)
        except ValueError as exc:
            raise WooCommerceError("WooCommerce API path is invalid") from exc
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise WooCommerceError(
                "Credential-bound egress accepts fixed relative API paths only"
            )
        if not _ALLOWED_API_PATH.fullmatch(parsed.path):
            raise WooCommerceError("WooCommerce API path is outside the signed allowlist")
        target = parsed.path
        if query:
            if not isinstance(query, dict):
                raise WooCommerceError("WooCommerce query must be an object")
            target += "?" + urllib.parse.urlencode(query)
        return target

    def _redirect_target(self, location, current_target):
        if not isinstance(location, str) or not location.strip():
            raise WooCommerceError("WooCommerce redirect is missing a valid Location")
        try:
            resolved = urllib.parse.urlsplit(
                urllib.parse.urljoin(self._origin + current_target, location.strip())
            )
        except ValueError as exc:
            raise WooCommerceError("WooCommerce redirect target is invalid") from exc
        if resolved.username is not None or resolved.password is not None:
            raise WooCommerceError("WooCommerce redirect target contains user information")
        if resolved.scheme.lower() != "https":
            raise WooCommerceError("WooCommerce redirect attempted an HTTPS downgrade")
        try:
            port = resolved.port or 443
        except ValueError as exc:
            raise WooCommerceError("WooCommerce redirect port is invalid") from exc
        host = _normalise_hostname(resolved.hostname)
        if host != self._host or port != self._port:
            raise WooCommerceError(
                "WooCommerce redirect attempted to leave the credential-bound origin"
            )
        if not _ALLOWED_API_PATH.fullmatch(resolved.path):
            raise WooCommerceError("WooCommerce redirect path is outside the signed allowlist")
        target = resolved.path
        if resolved.query:
            target += "?" + resolved.query
        return target

    def _resolved_addresses(self):
        try:
            records = socket.getaddrinfo(
                self._host, self._port, type=socket.SOCK_STREAM
            )
        except socket.gaierror as exc:
            raise WooCommerceError("WooCommerce hostname could not be resolved") from exc
        addresses = []
        for record in records:
            try:
                address = ipaddress.ip_address(record[4][0]).compressed
            except ValueError as exc:
                raise WooCommerceError(
                    "WooCommerce hostname returned an invalid address"
                ) from exc
            if _ip_is_forbidden(address):
                raise WooCommerceError(
                    "WooCommerce hostname resolves to a private, local, reserved, or non-public address"
                )
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise WooCommerceError("WooCommerce hostname did not resolve to an address")
        return tuple(addresses)

    def _headers(self, body=None):
        headers = {
            "Accept": "application/json",
            "Authorization": _authorization_value(
                self._consumer_key, self._consumer_secret
            ),
            "User-Agent": "RailCall-WooCommerce/1.0.0",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        return headers

    def _send_once(self, method, target, addresses, address_index, body=None):
        address = addresses[address_index % len(addresses)]
        connection = self._PinnedHTTPSConnection(
            self._host,
            self._port,
            address,
            frozenset(addresses),
            timeout=_TIMEOUT_SECONDS,
        )
        try:
            connection.request(method, target, body=body, headers=self._headers(body))
            response = connection.getresponse()
            status = int(response.status)
            response_body = response.read(_MAX_RESPONSE_BYTES + 1)
            response_headers = response.headers
            return status, response_body, response_headers
        finally:
            connection.close()

    def request_json(self, path, query, resource, expected_type):
        target = self._request_target(path, query)
        addresses = self._resolved_addresses()
        retries = 0
        redirects = 0
        requests_sent = 0
        while True:
            try:
                request_index = requests_sent
                requests_sent += 1
                status, body, response_headers = self._send_once(
                    "GET", target, addresses, request_index
                )
            except ssl.SSLError as exc:
                raise WooCommerceError(
                    "WooCommerce TLS certificate validation failed"
                ) from exc
            except (socket.timeout, TimeoutError) as exc:
                retries += 1
                if retries < _MAX_ATTEMPTS:
                    time.sleep(float(2 ** (retries - 1)))
                    continue
                raise WooCommerceError(
                    "WooCommerce request timed out after bounded retries; no write occurred"
                ) from exc
            except (OSError, http.client.HTTPException) as exc:
                retries += 1
                if retries < _MAX_ATTEMPTS:
                    time.sleep(float(2 ** (retries - 1)))
                    continue
                raise WooCommerceError(
                    "WooCommerce could not be reached after bounded retries; no write occurred"
                ) from exc

            if len(body) > _MAX_RESPONSE_BYTES:
                raise WooCommerceError("WooCommerce response exceeded the safe size limit")
            if status in _REDIRECT_STATUSES:
                if redirects >= _MAX_REDIRECTS:
                    raise WooCommerceError("WooCommerce exceeded the same-origin redirect limit")
                target = self._redirect_target(response_headers.get("Location"), target)
                redirects += 1
                continue
            if status == 429 or 500 <= status <= 599:
                retries += 1
                if retries < _MAX_ATTEMPTS:
                    time.sleep(_retry_delay(response_headers, retries))
                    continue
                raise _status_error(status, resource)
            if status != 200:
                raise _status_error(status, resource)

            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise WooCommerceError("WooCommerce returned invalid JSON") from exc
            if not isinstance(payload, expected_type):
                raise WooCommerceError(
                    f"WooCommerce returned an unexpected {resource} response format"
                )
            return payload, response_headers, requests_sent, status

    def request_write_json(self, path, payload, resource):
        """Perform one PUT attempt only; never retry an ambiguous mutation."""
        target = self._request_target(path)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        addresses = self._resolved_addresses()
        try:
            status, response_body, response_headers = self._send_once(
                "PUT", target, addresses, 0, body=body
            )
        except ssl.SSLError as exc:
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: TLS failed during the write attempt; the write was not retried"
            ) from exc
        except (socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: no definitive response after the write attempt; the write was not retried"
            ) from exc

        if len(response_body) > _MAX_RESPONSE_BYTES:
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: write response exceeded the safe size limit; the write was not retried"
            )
        if status in _REDIRECT_STATUSES:
            try:
                self._redirect_target(response_headers.get("Location"), target)
            except WooCommerceError as exc:
                raise WooCommerceUncertainError(
                    "UNKNOWN/UNCERTAIN: write redirect left the credential-bound origin; no second request was sent"
                ) from exc
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: same-origin write redirect was not followed and the write was not retried"
            )
        if status == 429:
            raise WooCommerceError(
                "WooCommerce rate-limited the write (HTTP 429); no retry was attempted"
            )
        if 500 <= status <= 599:
            raise WooCommerceUncertainError(
                f"UNKNOWN/UNCERTAIN: WooCommerce returned HTTP {status} after the write; the write was not retried"
            )
        if status not in (200, 201):
            raise _status_error(status, resource)
        try:
            result = json.loads(response_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: WooCommerce returned invalid JSON after the write; the write was not retried"
            ) from exc
        if not isinstance(result, dict):
            raise WooCommerceUncertainError(
                "UNKNOWN/UNCERTAIN: WooCommerce returned an unexpected write response; the write was not retried"
            )
        return result, status


def _get_transport():
    return CredentialBoundEgress.from_vault()


def _required_pagination_header(headers, name):
    raw = headers.get(name)
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise WooCommerceError(f"WooCommerce response is missing valid {name} pagination metadata") from exc
    if value < 0:
        raise WooCommerceError(f"WooCommerce response contains invalid {name} pagination metadata")
    return value


def _normalise_product(product):
    if not isinstance(product, dict):
        raise WooCommerceError("WooCommerce returned an unexpected product item format")
    return {
        "id": product.get("id"),
        "name": product.get("name"),
        "sku": product.get("sku"),
        "status": product.get("status"),
        "type": product.get("type"),
        "price": product.get("price"),
        "regular_price": product.get("regular_price"),
        "sale_price": product.get("sale_price"),
        "stock_status": product.get("stock_status"),
        "stock_quantity": product.get("stock_quantity"),
        "permalink": product.get("permalink"),
    }


def _portable_key(value, field="attribute name"):
    text = _required_text(value, field, 80).casefold().strip()
    if text.startswith("pa_"):
        text = text[3:]
    text = re.sub(r"[^a-z0-9]+", "_", text).strip("_")
    if not text:
        raise WooCommerceError(f"{field} is invalid")
    return text


def _portable_value(value, field="attribute value"):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, decimal.Decimal)) and not isinstance(value, bool):
        try:
            number = decimal.Decimal(str(value))
        except decimal.InvalidOperation as exc:
            raise WooCommerceError(f"{field} must be a finite scalar value") from exc
        if not number.is_finite():
            raise WooCommerceError(f"{field} must be a finite scalar value")
        return format(number.normalize(), "f")
    text = _required_text(value, field, 160).casefold()
    return re.sub(r"\s+", " ", text)


def _attribute_requirements(value, field):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise WooCommerceError(f"{field} must be an object")
    if len(value) > _MAX_MATCH_ATTRIBUTES:
        raise WooCommerceError(
            f"{field} must contain at most {_MAX_MATCH_ATTRIBUTES} attributes"
        )
    parsed = {}
    for raw_name, raw_expected in value.items():
        name = _portable_key(raw_name, field)
        values = raw_expected if isinstance(raw_expected, list) else [raw_expected]
        if not values or len(values) > _MAX_ATTRIBUTE_VALUES:
            raise WooCommerceError(
                f"{field}.{name} must contain between 1 and {_MAX_ATTRIBUTE_VALUES} values"
            )
        normalised = []
        for item in values:
            item_value = _portable_value(item, f"{field}.{name}")
            if item_value not in normalised:
                normalised.append(item_value)
        parsed[name] = normalised
    return parsed


def _parse_generic_match_inputs(inputs):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    stock_required = inputs.get("stock_required", "yes")
    if stock_required not in ("yes", "no"):
        raise WooCommerceError("stock_required must be yes or no")
    parsed = {
        "search": _optional_text(inputs.get("search"), "search", 200),
        "category": _optional_text(inputs.get("category"), "category", 120),
        "required_attributes": _attribute_requirements(
            inputs.get("required_attributes"), "required_attributes"
        ),
        "preferred_attributes": _attribute_requirements(
            inputs.get("preferred_attributes"), "preferred_attributes"
        ),
        "budget_max": _optional_budget(inputs.get("budget_max")),
        "stock_required": stock_required == "yes",
    }
    if not any(
        (
            parsed["search"],
            parsed["category"],
            parsed["required_attributes"],
            parsed["preferred_attributes"],
            parsed["budget_max"] is not None,
        )
    ):
        raise WooCommerceError(
            "provide search, category, required_attributes, preferred_attributes, or budget_max"
        )
    return parsed


def _portable_product(product):
    if not isinstance(product, dict):
        raise WooCommerceError("WooCommerce returned an unexpected product item format")
    product_id = product.get("id")
    if isinstance(product_id, bool) or not isinstance(product_id, int) or product_id < 1:
        raise WooCommerceError("WooCommerce returned a product with an invalid id")
    attributes = {}
    provenance = {}
    raw_attributes = product.get("attributes")
    if raw_attributes is None:
        raw_attributes = []
    if not isinstance(raw_attributes, list):
        raise WooCommerceError("WooCommerce returned invalid product attributes")
    for attribute in raw_attributes[:_MAX_MATCH_ATTRIBUTES]:
        if not isinstance(attribute, dict):
            continue
        raw_name = attribute.get("slug") or attribute.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        name = _portable_key(raw_name)
        raw_options = attribute.get("options")
        if not isinstance(raw_options, list):
            continue
        values = []
        for option in raw_options[:_MAX_ATTRIBUTE_VALUES]:
            try:
                item = _portable_value(option)
            except WooCommerceError:
                continue
            if item not in values:
                values.append(item)
        if values:
            attributes[name] = values
            provenance[name] = "woocommerce_product_attribute"

    def terms(field, key):
        values = []
        raw_terms = product.get(field)
        if not isinstance(raw_terms, list):
            return values
        for term in raw_terms[:_MAX_ATTRIBUTE_VALUES]:
            if not isinstance(term, dict):
                continue
            for raw in (term.get("slug"), term.get("name")):
                if isinstance(raw, str) and raw.strip():
                    item = _portable_value(raw)
                    if item not in values:
                        values.append(item)
        if values:
            provenance[key] = f"woocommerce_product_{field[:-1]}"
        return values

    attributes["category"] = terms("categories", "category")
    attributes["tag"] = terms("tags", "tag")
    product_type = product.get("type")
    if isinstance(product_type, str) and product_type.strip():
        attributes["type"] = [_portable_value(product_type)]
        provenance["type"] = "woocommerce_product_field"
    price = None
    raw_price = product.get("price")
    if isinstance(raw_price, str) and raw_price.strip():
        try:
            amount = decimal.Decimal(raw_price)
        except decimal.InvalidOperation:
            amount = None
        if amount is not None and amount.is_finite() and amount >= 0:
            price = amount
    available = product.get("status") == "publish" and product.get("stock_status") == "instock"
    return {
        "product_id": product_id,
        "name": product.get("name") or f"Product {product_id}",
        "sku": product.get("sku"),
        "attributes": attributes,
        "attribute_sources": provenance,
        "price": price,
        "stock_status": product.get("stock_status"),
        "stock_quantity": product.get("stock_quantity"),
        "availability": "available" if available else "unavailable",
        "permalink": product.get("permalink"),
    }


def _generic_attribute_evidence(product, name, expected, required):
    actual = product["attributes"].get(name) or []
    source = product["attribute_sources"].get(name)
    confirmed = bool(actual and source)
    matched_values = sorted(set(actual).intersection(expected)) if confirmed else []
    matched = bool(matched_values)
    if not confirmed:
        classification = "INSUFFICIENT_EVIDENCE"
        message = f"{name} is not confirmed in WooCommerce product attributes."
    elif matched:
        classification = "MATCH"
        message = f"{name} matches a requested value."
    elif required:
        classification = "HARD_REQUIREMENT_FAILED"
        message = f"{name} does not match any required value."
    else:
        classification = "PREFERENCE_NOT_MATCHED"
        message = f"{name} does not match the preferred values."
    return {
        "attribute": name,
        "expected": expected,
        "actual": actual if confirmed else None,
        "status": "confirmed" if confirmed else "not_confirmed",
        "source": source,
        "matched": matched,
        "matched_values": matched_values,
        "classification": classification,
        "message": message,
    }


def _generic_products_match(inputs, products, total_products, truncated):
    parsed = _parse_generic_match_inputs(inputs)
    candidates = []
    not_recommended = []
    category_expected = (
        [_portable_value(parsed["category"], "category")]
        if parsed["category"] is not None
        else None
    )
    required = dict(parsed["required_attributes"])
    if category_expected is not None:
        required["category"] = category_expected
    for raw_product in products:
        product = _portable_product(raw_product)
        required_evidence = [
            _generic_attribute_evidence(product, name, expected, True)
            for name, expected in sorted(required.items())
        ]
        preference_evidence = [
            _generic_attribute_evidence(product, name, expected, False)
            for name, expected in sorted(parsed["preferred_attributes"].items())
        ]
        failed = next(
            (item for item in required_evidence if item["classification"] == "HARD_REQUIREMENT_FAILED"),
            None,
        )
        unknown = next(
            (item for item in required_evidence if item["classification"] == "INSUFFICIENT_EVIDENCE"),
            None,
        )
        classification = "ELIGIBLE"
        reason = None
        if failed is not None:
            classification, reason = "HARD_REQUIREMENT_FAILED", failed["message"]
        elif unknown is not None:
            classification, reason = "INSUFFICIENT_EVIDENCE", unknown["message"]
        elif parsed["stock_required"] and product["availability"] != "available":
            classification, reason = "OUT_OF_STOCK", "Live WooCommerce availability is not in stock."
        elif product["price"] is None:
            classification, reason = "INSUFFICIENT_EVIDENCE", "Current WooCommerce price is not confirmed."
        elif parsed["budget_max"] is not None and product["price"] > parsed["budget_max"]:
            classification, reason = "BUDGET_EXCEEDED", "Current WooCommerce price exceeds budget_max."
        item = {
            "product": product,
            "required_evidence": required_evidence,
            "preference_evidence": preference_evidence,
            "required_matched": sum(1 for evidence in required_evidence if evidence["matched"]),
            "preference_matched": sum(1 for evidence in preference_evidence if evidence["matched"]),
            "preference_known": sum(1 for evidence in preference_evidence if evidence["status"] == "confirmed"),
        }
        if classification == "ELIGIBLE":
            candidates.append(item)
        else:
            not_recommended.append(
                {
                    "product_id": product["product_id"],
                    "name": product["name"],
                    "classification": classification,
                    "reason": reason,
                }
            )
    candidates.sort(
        key=lambda item: (
            -item["preference_matched"],
            -item["preference_known"],
            item["product"]["price"],
            item["product"]["name"].casefold(),
            item["product"]["product_id"],
        )
    )

    def card(candidate):
        product = candidate["product"]
        evidence = candidate["required_evidence"] + candidate["preference_evidence"]
        known = sum(1 for item in evidence if item["status"] == "confirmed")
        coverage = "high" if not evidence or known / len(evidence) >= 0.75 else "medium"
        return {
            "product_id": product["product_id"],
            "name": product["name"],
            "sku": product["sku"],
            "required_matches": {"matched": candidate["required_matched"], "total": len(required)},
            "preferences": {"matched": candidate["preference_matched"], "total": len(parsed["preferred_attributes"])},
            "evidence_coverage": coverage,
            "confidence": "high" if coverage == "high" else "medium",
            "why_it_matches": [item for item in evidence if item["matched"]],
            "tradeoffs": [item for item in candidate["preference_evidence"] if not item["matched"]],
            "live": {
                "price": format(product["price"], "f"),
                "stock_status": product["stock_status"],
                "stock_quantity": product["stock_quantity"],
                "availability": product["availability"],
                "permalink": product["permalink"],
            },
        }

    cards = [card(item) for item in candidates[:3]]
    provenance = []
    if cards:
        for item in cards[0]["why_it_matches"] + cards[0]["tradeoffs"]:
            provenance.append(
                {
                    "attribute": item["attribute"],
                    "value": item["actual"],
                    "status": item["status"],
                    "source": item["source"],
                }
            )
    return {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "products_match",
        "needs_more_information": False,
        "criteria": {
            "category": parsed["category"],
            "required_attributes": parsed["required_attributes"],
            "preferred_attributes": parsed["preferred_attributes"],
            "budget_max": None if parsed["budget_max"] is None else format(parsed["budget_max"], "f"),
            "stock_required": parsed["stock_required"],
        },
        "matching_policy": {
            "discovery": "live_woocommerce_products",
            "hard_requirements": "failed_or_unknown_eliminates",
            "ranking": "preference_matches_desc_then_evidence_desc_then_live_price_then_name",
            "tie_break": "casefolded_product_name_then_product_id",
            "html_descriptions_used": False,
        },
        "products_discovered": len(products),
        "products_available": total_products,
        "discovery_truncated": truncated,
        "best_match": cards[0] if cards else None,
        "alternatives": cards[1:],
        "not_recommended": not_recommended,
        "provenance": provenance,
        "message": (
            "Match derived from live WooCommerce structured product data."
            if cards
            else "No reliable match found from the confirmed WooCommerce product data."
        ),
    }


def _inventory_inputs(inputs):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    product_ids = inputs.get("product_ids")
    if not isinstance(product_ids, list) or not product_ids:
        raise WooCommerceError("product_ids must be a non-empty array")
    if len(product_ids) > _MAX_INVENTORY_PRODUCTS:
        raise WooCommerceError(f"product_ids must contain at most {_MAX_INVENTORY_PRODUCTS} ids")
    ids = []
    for value in product_ids:
        product_id = _bounded_integer(value, "product_ids", None, 1, 9_223_372_036_854_775_807)
        if product_id not in ids:
            ids.append(product_id)
    return {
        "product_ids": ids,
        "low_stock_threshold": _bounded_integer(inputs.get("low_stock_threshold"), "low_stock_threshold", 5, 0, 1_000_000_000),
        "window_days": _bounded_integer(inputs.get("window_days"), "window_days", 30, 1, 90),
        "lead_time_days": (
            None
            if inputs.get("lead_time_days") is None
            else _bounded_integer(inputs.get("lead_time_days"), "lead_time_days", None, 0, 365)
        ),
        "safety_stock_days": (
            None
            if inputs.get("safety_stock_days") is None
            else _bounded_integer(inputs.get("safety_stock_days"), "safety_stock_days", None, 0, 365)
        ),
    }


def _order_created_utc(order):
    raw = order.get("date_created_gmt") or order.get("date_created")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        created = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=datetime.timezone.utc)
    return created.astimezone(datetime.timezone.utc)


def _inventory_result(parsed, products, orders, now, sample_truncated):
    start = now - datetime.timedelta(days=parsed["window_days"])
    midpoint = start + datetime.timedelta(days=parsed["window_days"] / 2)
    observations = {
        product_id: {"total": 0, "earlier": 0, "recent": 0, "orders": 0}
        for product_id in parsed["product_ids"]
    }
    for order in orders:
        if not isinstance(order, dict) or order.get("status") not in _SALES_ORDER_STATUSES:
            continue
        created = _order_created_utc(order)
        if created is None or created < start or created > now:
            continue
        seen = set()
        line_items = order.get("line_items")
        if not isinstance(line_items, list):
            continue
        for line in line_items:
            if not isinstance(line, dict):
                continue
            product_id = line.get("product_id")
            if product_id not in observations:
                continue
            quantity = line.get("quantity")
            if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 0:
                continue
            observations[product_id]["total"] += quantity
            observations[product_id]["recent" if created >= midpoint else "earlier"] += quantity
            seen.add(product_id)
        for product_id in seen:
            observations[product_id]["orders"] += 1

    rows = []
    half_days = parsed["window_days"] / 2
    for product in products:
        product_id = product.get("id")
        observed = observations[product_id]
        stock = product.get("stock_quantity")
        if isinstance(stock, bool) or not isinstance(stock, int):
            stock = None
        velocity = observed["total"] / parsed["window_days"]
        cover = None if stock is None or velocity <= 0 else stock / velocity
        trend = "not_confirmed"
        if observed["orders"] >= 2 and observed["earlier"] > 0:
            earlier_rate = observed["earlier"] / half_days
            recent_rate = observed["recent"] / half_days
            ratio = recent_rate / earlier_rate
            trend = "rising" if ratio > 1.2 else "falling" if ratio < 0.8 else "stable"
        low_stock = "not_confirmed" if stock is None else stock <= parsed["low_stock_threshold"]
        reorder = "lead_time_required_for_reorder_assessment"
        if parsed["lead_time_days"] is not None:
            if cover is None:
                reorder = "not_confirmed"
            else:
                required_days = parsed["lead_time_days"] + (parsed["safety_stock_days"] or 0)
                reorder = "stockout_risk" if cover < required_days else "cover_exceeds_lead_time"
        rows.append(
            {
                "product_id": product_id,
                "name": product.get("name"),
                "sku": product.get("sku"),
                "current_stock": stock,
                "stock_status": product.get("stock_status"),
                "units_sold": observed["total"],
                "orders_observed": observed["orders"],
                "daily_sales_velocity": round(velocity, 4),
                "days_of_stock_cover": None if cover is None else round(cover, 1),
                "low_stock": low_stock,
                "sales_trend": trend,
                "reorder_assessment": reorder,
                "suggested_purchase_quantity": None,
                "evidence": {
                    "stock": "woocommerce_product_field" if stock is not None else "not_confirmed",
                    "sales": "woocommerce_order_line_items",
                    "lead_time": "command_input" if parsed["lead_time_days"] is not None else "not_provided",
                },
            }
        )
    return {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "inventory_analyze",
        "window_days": parsed["window_days"],
        "window_start": start.isoformat(),
        "checked_at": now.isoformat(),
        "low_stock_threshold": parsed["low_stock_threshold"],
        "lead_time_days": parsed["lead_time_days"],
        "safety_stock_days": parsed["safety_stock_days"],
        "sample_truncated": sample_truncated,
        "products": rows,
        "reorder_quantity_policy": "not_calculated_without_supplier_and_inbound_inventory_data",
        "provenance": [
            {"metric": "current_stock", "source": "woocommerce_products_api"},
            {"metric": "units_sold", "source": "woocommerce_orders_api_line_items"},
            {"metric": "daily_sales_velocity", "source": "deterministic_calculation"},
            {"metric": "days_of_stock_cover", "source": "deterministic_calculation"},
        ],
    }


def _normalise_order_summary(order):
    if not isinstance(order, dict):
        raise WooCommerceError("WooCommerce returned an unexpected order item format")
    line_items = order.get("line_items")
    if not isinstance(line_items, list):
        line_items = []
    return {
        "id": order.get("id"),
        "number": order.get("number"),
        "status": order.get("status"),
        "currency": order.get("currency"),
        "total": order.get("total"),
        "date_created": order.get("date_created"),
        "date_modified": order.get("date_modified"),
        "payment_method": order.get("payment_method"),
        "payment_method_title": order.get("payment_method_title"),
        "line_items_count": len(line_items),
    }


def _normalise_line_item(item):
    if not isinstance(item, dict):
        raise WooCommerceError("WooCommerce returned an unexpected order line item format")
    return {
        "id": item.get("id"),
        "product_id": item.get("product_id"),
        "variation_id": item.get("variation_id"),
        "name": item.get("name"),
        "sku": item.get("sku"),
        "quantity": item.get("quantity"),
        "price": item.get("price"),
        "subtotal": item.get("subtotal"),
        "total": item.get("total"),
    }


def _normalise_order_detail(order):
    summary = _normalise_order_summary(order)
    raw_line_items = order.get("line_items")
    if not isinstance(raw_line_items, list):
        raise WooCommerceError("WooCommerce returned invalid order line items")
    line_items = [_normalise_line_item(item) for item in raw_line_items[:100]]
    summary.update(
        {
            "created_via": order.get("created_via"),
            "discount_total": order.get("discount_total"),
            "shipping_total": order.get("shipping_total"),
            "total_tax": order.get("total_tax"),
            "prices_include_tax": order.get("prices_include_tax"),
            "date_paid": order.get("date_paid"),
            "date_completed": order.get("date_completed"),
            "line_items": line_items,
            "line_items_truncated": len(raw_line_items) > len(line_items),
        }
    )
    return summary


def _read_artifact(transport, path, attempts, status):
    return {
        "provider": _PROVIDER,
        "method": "GET",
        "destination": transport.origin,
        "path": path,
        "http_status": status,
        "attempts": attempts,
    }


def _write_artifact(transport, path, resource_id, old_value, new_value, confirmed_value):
    return {
        "provider": _PROVIDER,
        "method": "PUT",
        "destination": transport.origin,
        "path": path,
        "resource_id": resource_id,
        "old_value": old_value,
        "new_value": new_value,
        "confirmed_value": confirmed_value,
        "write_attempts": 1,
        "confirmation_method": "GET",
    }


def _stale_refusal(
    transport,
    path,
    operation,
    resource_name,
    resource_id,
    value_name,
    expected,
    actual,
    proposed,
    read_attempts,
):
    output = {
        "ok": False,
        "status": "STALE_APPROVAL_REFUSED",
        "provider": _PROVIDER,
        "operation": operation,
        resource_name: resource_id,
        f"expected_{value_name}": expected,
        f"actual_{value_name}": actual,
        f"proposed_{value_name}": proposed,
        "mutation_performed": False,
        "read_attempts": read_attempts,
        "write_attempts": 0,
    }
    artifact = {
        "provider": _PROVIDER,
        "method": "GET",
        "destination": transport.origin,
        "path": path,
        "resource_id": resource_id,
        "decision": "STALE_APPROVAL_REFUSED",
        "expected_value": expected,
        "actual_value": actual,
        "proposed_value": proposed,
        "mutation_performed": False,
    }
    return output, artifact


def woocommerce_products_search(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    search = _optional_text(inputs.get("search"), "search", 200)
    sku = _optional_text(inputs.get("sku"), "sku", 200)
    if search is None and sku is None:
        raise WooCommerceError("provide at least one of search or sku")
    page = _bounded_integer(inputs.get("page"), "page", 1, 1, 1_000_000)
    per_page = _bounded_integer(inputs.get("per_page"), "per_page", 20, 1, 100)

    query = {"page": page, "per_page": per_page}
    if search is not None:
        query["search"] = search
    if sku is not None:
        query["sku"] = sku

    transport = _get_transport()
    products, headers, attempts, status = transport.request_json(
        _PRODUCTS_PATH, query, "products", list
    )
    normalized = [_normalise_product(product) for product in products]
    output = {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "products_search",
        "count": len(normalized),
        "page": page,
        "per_page": per_page,
        "total": _required_pagination_header(headers, "X-WP-Total"),
        "total_pages": _required_pagination_header(headers, "X-WP-TotalPages"),
        "attempts": attempts,
        "products": normalized,
    }
    artifact = _read_artifact(transport, _PRODUCTS_PATH, attempts, status)
    return output, artifact


def woocommerce_products_match(inputs: dict, context: dict):
    transport = _get_transport()
    parsed = _parse_generic_match_inputs(inputs)
    query = {"page": 1, "per_page": _MAX_MATCH_PRODUCTS, "status": "publish"}
    if parsed["search"] is not None:
        query["search"] = parsed["search"]
    products, headers, _attempts, _status = transport.request_json(
        _PRODUCTS_PATH, query, "products", list
    )
    total = _required_pagination_header(headers, "X-WP-Total")
    output = _generic_products_match(inputs, products, total, total > len(products))
    return output, {}


def woocommerce_product_get(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    product_id = _bounded_integer(
        inputs.get("product_id"), "product_id", None, 1, 9_223_372_036_854_775_807
    )
    transport = _get_transport()
    path = f"{_PRODUCTS_PATH}/{product_id}"
    product, _headers, attempts, status = transport.request_json(
        path, None, "product", dict
    )
    output = {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "product_get",
        "attempts": attempts,
        "product": _normalise_product(product),
    }
    artifact = _read_artifact(transport, path, attempts, status)
    return output, artifact


def woocommerce_inventory_analyze(inputs: dict, context: dict):
    parsed = _inventory_inputs(inputs)
    transport = _get_transport()
    products = []
    for product_id in parsed["product_ids"]:
        path = f"{_PRODUCTS_PATH}/{product_id}"
        product, _headers, _attempts, _status = transport.request_json(
            path, None, "product", dict
        )
        if product.get("id") != product_id:
            raise WooCommerceError("WooCommerce returned a mismatched product id")
        products.append(product)

    now = datetime.datetime.now(datetime.timezone.utc)
    after = now - datetime.timedelta(days=parsed["window_days"])
    orders = []
    page = 1
    total_pages = 1
    while page <= total_pages and page <= _MAX_INVENTORY_ORDER_PAGES:
        query = {
            "after": after.isoformat().replace("+00:00", "Z"),
            "page": page,
            "per_page": 100,
        }
        batch, headers, _attempts, _status = transport.request_json(
            _ORDERS_PATH, query, "orders", list
        )
        orders.extend(batch)
        total_pages = _required_pagination_header(headers, "X-WP-TotalPages")
        page += 1
    output = _inventory_result(
        parsed,
        products,
        orders,
        now,
        sample_truncated=total_pages > _MAX_INVENTORY_ORDER_PAGES,
    )
    return output, {}


def woocommerce_orders_list(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    order_status = _optional_order_status(inputs.get("status"))
    product_id = inputs.get("product_id")
    if product_id is not None:
        product_id = _bounded_integer(
            product_id, "product_id", None, 1, 9_223_372_036_854_775_807
        )
    page = _bounded_integer(inputs.get("page"), "page", 1, 1, 1_000_000)
    per_page = _bounded_integer(inputs.get("per_page"), "per_page", 20, 1, 100)
    query = {"page": page, "per_page": per_page}
    if order_status is not None:
        query["status"] = order_status
    if product_id is not None:
        query["product"] = product_id

    transport = _get_transport()
    orders, headers, attempts, status = transport.request_json(
        _ORDERS_PATH, query, "orders", list
    )
    normalized = [_normalise_order_summary(order) for order in orders]
    output = {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "orders_list",
        "count": len(normalized),
        "page": page,
        "per_page": per_page,
        "total": _required_pagination_header(headers, "X-WP-Total"),
        "total_pages": _required_pagination_header(headers, "X-WP-TotalPages"),
        "attempts": attempts,
        "orders": normalized,
    }
    artifact = _read_artifact(transport, _ORDERS_PATH, attempts, status)
    return output, artifact


def woocommerce_order_get(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    order_id = _bounded_integer(
        inputs.get("order_id"), "order_id", None, 1, 9_223_372_036_854_775_807
    )
    transport = _get_transport()
    path = f"{_ORDERS_PATH}/{order_id}"
    order, _headers, attempts, status = transport.request_json(
        path, None, "order", dict
    )
    output = {
        "ok": True,
        "provider": _PROVIDER,
        "operation": "order_get",
        "attempts": attempts,
        "order": _normalise_order_detail(order),
    }
    artifact = _read_artifact(transport, path, attempts, status)
    return output, artifact


def _product_state(transport, product_id):
    path = f"{_PRODUCTS_PATH}/{product_id}"
    product, _headers, attempts, _status = transport.request_json(
        path, None, "product", dict
    )
    return product, path, attempts


def _order_state(transport, order_id):
    path = f"{_ORDERS_PATH}/{order_id}"
    order, _headers, attempts, _status = transport.request_json(
        path, None, "order", dict
    )
    return order, path, attempts


def _uncertain_after_reconciliation(error, observed, desired, field):
    if observed == desired:
        return "confirmed_after_uncertain_response"
    raise WooCommerceUncertainError(
        f"UNKNOWN/UNCERTAIN: write had no definitive response; reconciliation observed {field}={observed!r}, expected {desired!r}; do not retry blindly"
    ) from error


def woocommerce_product_update_stock(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    product_id = _bounded_integer(
        inputs.get("product_id"), "product_id", None, 1, 9_223_372_036_854_775_807
    )
    expected = _bounded_integer(
        inputs.get("expected_stock_quantity"),
        "expected_stock_quantity",
        None,
        0,
        2_147_483_647,
    )
    proposed = _bounded_integer(
        inputs.get("new_stock_quantity"),
        "new_stock_quantity",
        None,
        0,
        2_147_483_647,
    )
    _optional_text(inputs.get("reason"), "reason", 500)
    if proposed == expected:
        raise WooCommerceError("new_stock_quantity must differ from expected_stock_quantity")

    transport = _get_transport()
    before, path, read_attempts = _product_state(transport, product_id)
    if before.get("manage_stock") is not True:
        raise WooCommerceError("product does not have managed stock enabled")
    current = before.get("stock_quantity")
    if isinstance(current, bool) or not isinstance(current, int):
        raise WooCommerceError("product returned an invalid stock quantity")
    if current != expected:
        return _stale_refusal(
            transport,
            path,
            "product_update_stock",
            "product_id",
            product_id,
            "stock",
            expected,
            current,
            proposed,
            read_attempts,
        )

    write_result = "confirmed"
    try:
        _response, _write_status = transport.request_write_json(
            path, {"stock_quantity": proposed}, "product stock"
        )
    except WooCommerceUncertainError as exc:
        after, _path, confirm_attempts = _product_state(transport, product_id)
        write_result = _uncertain_after_reconciliation(
            exc, after.get("stock_quantity"), proposed, "stock_quantity"
        )
    else:
        after, _path, confirm_attempts = _product_state(transport, product_id)
    confirmed = after.get("stock_quantity")
    if confirmed != proposed:
        raise WooCommerceUncertainError(
            f"UNKNOWN/UNCERTAIN: WooCommerce acknowledged the write but confirmation observed stock_quantity={confirmed!r}; do not retry blindly"
        )
    output = {
        "ok": True,
        "status": "RECONCILED" if write_result != "confirmed" else "APPLIED",
        "provider": _PROVIDER,
        "operation": "product_update_stock",
        "product_id": product_id,
        "old_stock_quantity": current,
        "new_stock_quantity": proposed,
        "confirmed_stock_quantity": confirmed,
        "write_result": write_result,
        "read_attempts": read_attempts + confirm_attempts,
        "write_attempts": 1,
        "mutation_performed": True,
    }
    artifact = _write_artifact(
        transport, path, product_id, current, proposed, confirmed
    )
    return output, artifact


def woocommerce_product_update_price(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    product_id = _bounded_integer(
        inputs.get("product_id"), "product_id", None, 1, 9_223_372_036_854_775_807
    )
    expected_text, expected_amount = _money_text(
        inputs.get("expected_regular_price"), "expected_regular_price"
    )
    proposed_text, proposed_amount = _money_text(
        inputs.get("new_regular_price"), "new_regular_price"
    )
    _optional_text(inputs.get("reason"), "reason", 500)
    if proposed_amount == expected_amount:
        raise WooCommerceError("new_regular_price must differ from expected_regular_price")

    transport = _get_transport()
    before, path, read_attempts = _product_state(transport, product_id)
    current_text = before.get("regular_price")
    current_clean, current_amount = _money_text(current_text, "current regular price")
    if current_amount != expected_amount:
        return _stale_refusal(
            transport,
            path,
            "product_update_price",
            "product_id",
            product_id,
            "price",
            expected_text,
            current_clean,
            proposed_text,
            read_attempts,
        )

    write_result = "confirmed"
    try:
        _response, _write_status = transport.request_write_json(
            path, {"regular_price": proposed_text}, "product price"
        )
    except WooCommerceUncertainError as exc:
        after, _path, confirm_attempts = _product_state(transport, product_id)
        observed_text, observed_amount = _money_text(
            after.get("regular_price"), "confirmed regular price"
        )
        write_result = _uncertain_after_reconciliation(
            exc, observed_amount, proposed_amount, "regular_price"
        )
    else:
        after, _path, confirm_attempts = _product_state(transport, product_id)
        observed_text, observed_amount = _money_text(
            after.get("regular_price"), "confirmed regular price"
        )
    if observed_amount != proposed_amount:
        raise WooCommerceUncertainError(
            f"UNKNOWN/UNCERTAIN: WooCommerce acknowledged the write but confirmation observed regular_price={observed_text!r}; do not retry blindly"
        )
    output = {
        "ok": True,
        "status": "RECONCILED" if write_result != "confirmed" else "APPLIED",
        "provider": _PROVIDER,
        "operation": "product_update_price",
        "product_id": product_id,
        "old_regular_price": current_clean,
        "new_regular_price": proposed_text,
        "confirmed_regular_price": observed_text,
        "write_result": write_result,
        "read_attempts": read_attempts + confirm_attempts,
        "write_attempts": 1,
        "mutation_performed": True,
    }
    artifact = _write_artifact(
        transport, path, product_id, current_clean, proposed_text, observed_text
    )
    return output, artifact


def woocommerce_order_update_status(inputs: dict, context: dict):
    if not isinstance(inputs, dict):
        raise WooCommerceError("inputs must be an object")
    order_id = _bounded_integer(
        inputs.get("order_id"), "order_id", None, 1, 9_223_372_036_854_775_807
    )
    expected = _safe_write_status(inputs.get("expected_status"), "expected_status")
    proposed = _safe_write_status(inputs.get("new_status"), "new_status")
    _optional_text(inputs.get("reason"), "reason", 500)
    if proposed == expected:
        raise WooCommerceError("new_status must differ from expected_status")

    transport = _get_transport()
    before, path, read_attempts = _order_state(transport, order_id)
    current = before.get("status")
    if current != expected:
        return _stale_refusal(
            transport,
            path,
            "order_update_status",
            "order_id",
            order_id,
            "status",
            expected,
            current,
            proposed,
            read_attempts,
        )

    write_result = "confirmed"
    try:
        _response, _write_status = transport.request_write_json(
            path, {"status": proposed}, "order status"
        )
    except WooCommerceUncertainError as exc:
        after, _path, confirm_attempts = _order_state(transport, order_id)
        write_result = _uncertain_after_reconciliation(
            exc, after.get("status"), proposed, "status"
        )
    else:
        after, _path, confirm_attempts = _order_state(transport, order_id)
    confirmed = after.get("status")
    if confirmed != proposed:
        raise WooCommerceUncertainError(
            f"UNKNOWN/UNCERTAIN: WooCommerce acknowledged the write but confirmation observed status={confirmed!r}; do not retry blindly"
        )
    output = {
        "ok": True,
        "status": "RECONCILED" if write_result != "confirmed" else "APPLIED",
        "provider": _PROVIDER,
        "operation": "order_update_status",
        "order_id": order_id,
        "old_status": current,
        "new_status": proposed,
        "confirmed_status": confirmed,
        "write_result": write_result,
        "read_attempts": read_attempts + confirm_attempts,
        "write_attempts": 1,
        "mutation_performed": True,
    }
    artifact = _write_artifact(
        transport, path, order_id, current, proposed, confirmed
    )
    return output, artifact

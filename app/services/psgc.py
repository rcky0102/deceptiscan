"""Philippine Standard Geographic Code (PSGC) lookups.

The public PSGC API is the source of truth. Responses are cached in memory so
cascading dropdowns stay responsive and we do not re-fetch the same list for
every request. Only codes and names are exposed to the browser.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

__all__ = [
    "PsgcError",
    "get_regions",
    "get_provinces",
    "get_province_options",
    "get_cities",
    "get_barangays",
]

BASE_URL = os.getenv(
    "PSGC_API_BASE_URL", "https://psgc.gitlab.io/api"
).rstrip("/")
CACHE_TTL = int(os.getenv("PSGC_CACHE_TTL", "86400"))
TIMEOUT = float(os.getenv("PSGC_TIMEOUT", "10"))

_CODE_PATTERN = re.compile(r"^\d{9,10}$")
_cache: dict[str, tuple[float, list[dict[str, str]]]] = {}
_lock = threading.Lock()


class PsgcError(RuntimeError):
    """Raised when PSGC data cannot be loaded or a code is invalid."""


def _validate_code(code: str | None, label: str) -> str:
    code = (code or "").strip()
    if not _CODE_PATTERN.fullmatch(code):
        raise PsgcError(f"Select a valid {label}.")
    return code


def _normalize(payload: list[dict]) -> list[dict[str, str]]:
    items = [
        {"code": str(item["code"]), "name": str(item["name"])}
        for item in payload
        if item.get("code") and item.get("name")
    ]
    items.sort(key=lambda item: item["name"].casefold())
    return items


def _fetch(path: str) -> list[dict[str, str]]:
    now = time.monotonic()

    with _lock:
        cached = _cache.get(path)
        if cached and cached[0] > now:
            return cached[1]

    request = Request(
        f"{BASE_URL}{path}",
        headers={
            "Accept": "application/json",
            "User-Agent": "DeceptiScan/1.0 (+https://deceptiscan.app)",
        },
    )

    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
        raise PsgcError(
            "PSGC address data is unavailable right now. Please try again."
        ) from exc

    if not isinstance(payload, list):
        raise PsgcError("PSGC returned an unexpected response.")

    items = _normalize(payload)

    with _lock:
        _cache[path] = (now + CACHE_TTL, items)

    return items


def get_regions() -> list[dict[str, str]]:
    """Return all regions."""
    return _fetch("/regions/")


def get_provinces(region_code: str) -> list[dict[str, str]]:
    """Return the provinces of a region.

    The NCR has no provinces; this returns an empty list for it.
    """
    region_code = _validate_code(region_code, "region")
    return _fetch(f"/regions/{region_code}/provinces/")


def get_province_options(region_code: str) -> list[dict[str, str]]:
    """Return provinces plus independent cities for a region.

    Independent cities (for example Cotabato City and Isabela City) are not
    part of any province, so they are exposed alongside provinces with
    ``kind = "city"``.
    """
    provinces = get_provinces(region_code)
    if not provinces:
        # The NCR is handled as a single province-level area by the UI.
        return []

    province_city_codes: set[str] = set()
    for province in provinces:
        province_city_codes.update(
            city["code"] for city in get_cities(province_code=province["code"])
        )

    options = [{**province, "kind": "province"} for province in provinces]
    options.extend(
        {**city, "kind": "city"}
        for city in get_cities(region_code=region_code)
        if city["code"] not in province_city_codes
    )
    options.sort(key=lambda item: item["name"].casefold())
    return options


def get_cities(
    *, region_code: str | None = None, province_code: str | None = None
) -> list[dict[str, str]]:
    """Return cities/municipalities for a province, or directly for a region.

    Looking up by region is required for the NCR, which has no province level.
    """
    if province_code:
        province_code = _validate_code(province_code, "province")
        return _fetch(f"/provinces/{province_code}/cities-municipalities/")

    if region_code:
        region_code = _validate_code(region_code, "region")
        return _fetch(f"/regions/{region_code}/cities-municipalities/")

    raise PsgcError("Select a region or province first.")


def get_barangays(city_code: str) -> list[dict[str, str]]:
    """Return the barangays of a city or municipality."""
    city_code = _validate_code(city_code, "city or municipality")
    return _fetch(f"/cities-municipalities/{city_code}/barangays/")

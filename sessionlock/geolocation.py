"""IP-derived network context resolvers for SessionLock host applications."""

import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from http.client import HTTPException
from urllib.error import URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen


class IPWhoNetworkResolver:
    """Resolve country and ASN with IPWho.is and persistently cache results.

    Public client IP addresses are sent to the provider over HTTPS. For a
    localhost/private request, the provider's no-argument endpoint resolves
    the SessionLock host's public egress address; it is explicitly identified
    as host-network context and must not be presented as the browser's physical
    location. No request-supplied forwarded header is read here.
    """

    CACHE_TTL_SECONDS = 12 * 60 * 60
    STALE_CACHE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
    FAILURE_BACKOFF_SECONDS = 5 * 60
    MAX_CACHE_ROWS = 10000
    MAX_RESPONSE_BYTES = 65536
    ENDPOINT = "https://ipwho.is/"

    def __init__(self, database_path, timeout=2.5):
        self.database_path = os.fspath(database_path)
        self.timeout = float(timeout)
        self._lock = threading.RLock()
        self._failure_until = {}
        parent = os.path.dirname(os.path.abspath(self.database_path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_ip_intelligence ("
                "lookup_key TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                "fetched_at REAL NOT NULL)"
            )
            connection.execute(
                "DELETE FROM sessionlock_ip_intelligence WHERE fetched_at < ?",
                (time.time() - self.STALE_CACHE_MAX_AGE_SECONDS,),
            )

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _read_cache(self, key):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload, fetched_at FROM sessionlock_ip_intelligence "
                "WHERE lookup_key = ?", (key,)
            ).fetchone()
        if row is None:
            return None, False
        age = time.time() - float(row["fetched_at"])
        if age > self.STALE_CACHE_MAX_AGE_SECONDS:
            with self._connect() as connection:
                connection.execute(
                    "DELETE FROM sessionlock_ip_intelligence WHERE lookup_key = ?",
                    (key,),
                )
            return None, False
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError):
            return None, False
        if not isinstance(payload, dict):
            return None, False
        fresh = age < self.CACHE_TTL_SECONDS
        return payload, fresh

    def _write_cache(self, key, payload):
        now = time.time()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_ip_intelligence(lookup_key, payload, fetched_at) "
                "VALUES (?, ?, ?) ON CONFLICT(lookup_key) DO UPDATE SET "
                "payload=excluded.payload, fetched_at=excluded.fetched_at",
                (key, json.dumps(payload, separators=(",", ":")), now),
            )
            connection.execute(
                "DELETE FROM sessionlock_ip_intelligence WHERE lookup_key IN ("
                "SELECT lookup_key FROM sessionlock_ip_intelligence "
                "ORDER BY fetched_at DESC LIMIT -1 OFFSET ?)",
                (self.MAX_CACHE_ROWS,),
            )

    @staticmethod
    def _unavailable(source, status="unavailable"):
        return {
            "country": "Unavailable",
            "asn": "Unavailable",
            "country_name": "Unavailable",
            "network_ip": "Unavailable",
            "organization": "Unavailable",
            "source": source,
            "country_source": source,
            "asn_source": source,
            "status": status,
        }

    @staticmethod
    def _normalize(payload, source):
        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise ValueError("The network intelligence service returned no record.")
        try:
            resolved_ip = ipaddress.ip_address(payload.get("ip", ""))
        except (TypeError, ValueError) as error:
            raise ValueError("The network intelligence service returned an invalid IP.") from error
        if not resolved_ip.is_global:
            raise ValueError("The network intelligence service did not resolve a public IP.")

        country = payload.get("country_code")
        country = country.upper() if isinstance(country, str) else ""
        if not re.fullmatch(r"[A-Z]{2}", country):
            country = "Unknown"

        connection = payload.get("connection")
        connection = connection if isinstance(connection, dict) else {}
        raw_asn = connection.get("asn")
        if isinstance(raw_asn, int) and raw_asn > 0:
            asn = "AS%d" % raw_asn
        elif isinstance(raw_asn, str) and re.fullmatch(r"(?:AS)?[0-9]+", raw_asn.strip(), re.I):
            asn = raw_asn.strip().upper()
            if not asn.startswith("AS"):
                asn = "AS" + asn
        else:
            asn = "Unknown"
        country_name = payload.get("country")
        organization = connection.get("org") or connection.get("isp") or "Unknown"
        return {
            "country": country,
            "asn": asn,
            "country_name": country_name if isinstance(country_name, str) and country_name else "Unknown",
            "network_ip": resolved_ip.compressed,
            "organization": str(organization)[:160],
            "source": source,
            "country_source": source,
            "asn_source": source,
            "status": "live",
        }

    def _fetch(self, address, host_egress):
        endpoint = self.ENDPOINT if host_egress else self.ENDPOINT + quote(address, safe=":")
        request = Request(
            endpoint,
            headers={
                "Accept": "application/json",
                "User-Agent": "SessionLock/0.14 network-context",
            },
        )
        with urlopen(request, timeout=self.timeout) as response:
            final_url = urlparse(response.geturl())
            if final_url.scheme != "https" or final_url.hostname != "ipwho.is":
                raise URLError("The network intelligence service redirected outside its HTTPS endpoint.")
            if response.status != 200:
                raise URLError("The network intelligence service returned HTTP %s." % response.status)
            body = response.read(self.MAX_RESPONSE_BYTES + 1)
        if len(body) > self.MAX_RESPONSE_BYTES:
            raise ValueError("The network intelligence response exceeded the size limit.")
        payload = json.loads(body.decode("utf-8"))
        source = (
            "IPWho.is · app host public egress"
            if host_egress
            else "IPWho.is · observed client IP"
        )
        return self._normalize(payload, source)

    def resolve(self, address):
        """Return normalized country/ASN data with a fresh or stale cache fallback."""
        with self._lock:
            return self._resolve(address)

    def _resolve(self, address):
        try:
            parsed = ipaddress.ip_address(address)
        except (TypeError, ValueError):
            return self._unavailable("No valid request IP was available.")

        if parsed.is_global:
            key = parsed.compressed
            host_egress = False
            source = "IPWho.is · observed client IP"
        elif parsed.is_loopback or parsed.is_private or parsed.is_link_local:
            key = "__app_host_public_egress__"
            host_egress = True
            source = "App host public egress · IPWho.is"
        else:
            return self._unavailable("The request address is not a public client IP.")

        cached, fresh = self._read_cache(key)
        if fresh:
            cached["status"] = "cached"
            return cached
        if self._failure_until.get(key, 0) > time.time():
            if cached:
                cached["status"] = "stale cache"
                cached["source"] = cached.get("source", source) + " · stale cache"
                return cached
            return self._unavailable(source + " · retry delayed")
        try:
            result = self._fetch(key if not host_egress else "", host_egress)
        except (
            OSError,
            URLError,
            HTTPException,
            ValueError,
            UnicodeError,
            json.JSONDecodeError,
        ):
            self._failure_until[key] = time.time() + self.FAILURE_BACKOFF_SECONDS
            if cached:
                cached["status"] = "stale cache"
                cached["source"] = cached.get("source", source) + " · stale cache"
                return cached
            return self._unavailable(source + " · lookup failed")
        self._failure_until.pop(key, None)
        self._write_cache(key, result)
        return result


class MaxMindCountryResolver:
    """Resolve public IP addresses to ISO country codes using a local MMDB.

    IP geolocation is approximate. Private, loopback, reserved, missing, or
    unindexed addresses are returned as ``Unavailable`` or ``Unknown`` rather
    than being assigned a guessed country.
    """

    def __init__(self, database_path):
        database_path = os.fspath(database_path)
        if not os.path.isfile(database_path):
            raise FileNotFoundError(
                "GeoIP database not found at %s. Set "
                "SESSIONLOCK_GEOIP_DATABASE_PATH to a valid .mmdb file."
                % database_path
            )
        try:
            import geoip2.database
            import geoip2.errors
        except ImportError as error:
            raise RuntimeError(
                "Country lookup is enabled, but its optional dependency is missing. "
                "Install SessionLock with the geoip extra: python3 -m pip install '.[geoip]'."
            ) from error

        self._reader = geoip2.database.Reader(database_path)
        self._address_not_found = geoip2.errors.AddressNotFoundError

    def __call__(self, address):
        try:
            parsed_address = ipaddress.ip_address(address)
        except (TypeError, ValueError):
            return "Unavailable"
        if not parsed_address.is_global:
            return "Unavailable"

        try:
            record = self._reader.country(str(parsed_address))
        except self._address_not_found:
            return "Unknown"
        return record.country.iso_code or "Unknown"

    def close(self):
        """Close the underlying database reader when the host app shuts down."""
        self._reader.close()


class MaxMindASNResolver:
    """Resolve public IP addresses to an ASN using a local MaxMind ASN MMDB."""

    def __init__(self, database_path):
        database_path = os.fspath(database_path)
        if not os.path.isfile(database_path):
            raise FileNotFoundError(
                "ASN database not found at %s. Set "
                "SESSIONLOCK_ASN_DATABASE_PATH to a valid ASN .mmdb file."
                % database_path
            )
        try:
            import geoip2.database
            import geoip2.errors
        except ImportError as error:
            raise RuntimeError(
                "ASN lookup is enabled, but its optional dependency is missing. "
                "Install SessionLock with the geoip extra."
            ) from error

        self._reader = geoip2.database.Reader(database_path)
        self._address_not_found = geoip2.errors.AddressNotFoundError

    def __call__(self, address):
        try:
            parsed_address = ipaddress.ip_address(address)
        except (TypeError, ValueError):
            return "Unavailable"
        if not parsed_address.is_global:
            return "Unavailable"

        try:
            record = self._reader.asn(str(parsed_address))
        except self._address_not_found:
            return "Unknown"
        if record.autonomous_system_number is None:
            return "Unknown"
        return "AS%d" % record.autonomous_system_number

    def close(self):
        self._reader.close()

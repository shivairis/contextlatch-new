"""Network context resolution for ContextLatch.

Provides IP scope classification, GeoIP country lookup, and ASN/organization
resolution with offline fallbacks and optional MaxMind .mmdb support.
"""

import ipaddress
import logging
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("contextlatch.network")

# Offline fallback data for common IP ranges
# In production, use MaxMind GeoLite2 databases
OFFLINE_ASN_DB = {
    # Format: "network": {"asn": "AS12345", "org": "Organization Name", "country": "US"}
    "8.8.8.0/24": {"asn": "AS15169", "org": "Google LLC", "country": "US"},
    "1.1.1.0/24": {"asn": "AS13335", "org": "Cloudflare, Inc.", "country": "US"},
    "9.9.9.0/24": {"asn": "AS19281", "org": "Quad9", "country": "US"},
    "142.250.0.0/16": {"asn": "AS15169", "org": "Google LLC", "country": "US"},
    "157.240.0.0/16": {"asn": "AS32934", "org": "Facebook, Inc.", "country": "US"},
    "13.107.0.0/16": {"asn": "AS8075", "org": "Microsoft Corporation", "country": "US"},
    "52.0.0.0/8": {"asn": "AS16509", "org": "Amazon.com, Inc.", "country": "US"},
    "34.0.0.0/8": {"asn": "AS15169", "org": "Google LLC", "country": "US"},
    "35.0.0.0/8": {"asn": "AS15169", "org": "Google LLC", "country": "US"},
}

# Private IP ranges (RFC 1918)
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
]


class NetworkResolver:
    """Resolve network context from IP addresses."""

    def __init__(self, mmdb_path: Optional[str] = None):
        self.mmdb_path = mmdb_path
        self._reader = None
        self._asn_reader = None
        self._init_maxmind()

    def _init_maxmind(self):
        """Initialize MaxMind readers if database files exist."""
        if not self.mmdb_path:
            return

        try:
            import maxminddb
            city_db = Path(self.mmdb_path) / "GeoLite2-City.mmdb"
            asn_db = Path(self.mmdb_path) / "GeoLite2-ASN.mmdb"

            if city_db.exists():
                self._reader = maxminddb.open_database(str(city_db))
                logger.info("Loaded MaxMind City database from %s", city_db)

            if asn_db.exists():
                self._asn_reader = maxminddb.open_database(str(asn_db))
                logger.info("Loaded MaxMind ASN database from %s", asn_db)

        except ImportError:
            logger.debug("maxminddb not installed, using offline fallback")
        except Exception as e:
            logger.warning("Failed to load MaxMind databases: %s", e)

    def close(self):
        """Close database readers."""
        if self._reader:
            self._reader.close()
        if self._asn_reader:
            self._asn_reader.close()

    def resolve(self, ip: str) -> Dict[str, str]:
        """Resolve full network context for an IP address."""
        ip_obj = self._parse_ip(ip)
        if not ip_obj:
            return self._unknown_result()

        scope = self._classify_scope(ip_obj)
        result = {
            "ip": ip,
            "scope": scope,
            "country": "unknown",
            "asn": "unknown",
            "org": "unknown"
        }

        # Try MaxMind first
        if self._reader or self._asn_reader:
            self._enrich_from_maxmind(ip_obj, result)
        else:
            self._enrich_from_offline(ip, result)

        return result

    def _parse_ip(self, ip: str) -> Optional["ipaddress.IPv4Address | ipaddress.IPv6Address"]:
        """Parse IP address string."""
        try:
            return ipaddress.ip_address(ip)
        except ValueError:
            logger.debug("Invalid IP address: %s", ip)
            return None

    def _classify_scope(self, ip_obj: "ipaddress.IPv4Address | ipaddress.IPv6Address") -> str:
        """Classify IP scope: loopback, private, public."""
        if ip_obj.is_loopback:
            return "loopback"
        if ip_obj.is_private or ip_obj.is_link_local:
            return "private"
        if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            return "reserved"
        return "public"

    def _enrich_from_maxmind(self, ip_obj, result: Dict[str, str]):
        """Enrich result using MaxMind databases."""
        try:
            if self._reader:
                city_data = self._reader.get(ip_obj)
                if city_data:
                    country = city_data.get("country", {}).get("iso_code")
                    if country:
                        result["country"] = country.lower()

            if self._asn_reader:
                asn_data = self._asn_reader.get(ip_obj)
                if asn_data:
                    asn = asn_data.get("autonomous_system_number")
                    org = asn_data.get("autonomous_system_organization")
                    if asn:
                        result["asn"] = f"AS{asn}"
                    if org:
                        result["org"] = org

        except Exception as e:
            logger.debug("MaxMind lookup failed for %s: %s", ip_obj, e)
            self._enrich_from_offline(str(ip_obj), result)

    def _enrich_from_offline(self, ip: str, result: Dict[str, str]):
        """Enrich result using offline fallback database."""
        try:
            ip_obj = ipaddress.ip_address(ip)
            for network_str, data in OFFLINE_ASN_DB.items():
                network = ipaddress.ip_network(network_str)
                if ip_obj in network:
                    result.update(data)
                    break
        except Exception:
            pass  # Keep defaults

    def _unknown_result(self) -> Dict[str, str]:
        """Return unknown result for invalid IPs."""
        return {
            "ip": "unknown",
            "scope": "unknown",
            "country": "unknown",
            "asn": "unknown",
            "org": "unknown"
        }


# Global resolver instance (lazy initialization)
_resolver: Optional[NetworkResolver] = None


def get_resolver(mmdb_path: Optional[str] = None) -> NetworkResolver:
    """Get or create global network resolver."""
    global _resolver
    if _resolver is None:
        _resolver = NetworkResolver(mmdb_path)
    return _resolver


def resolve_network_context(ip: str, mmdb_path: Optional[str] = None) -> Dict[str, str]:
    """Convenience function to resolve network context."""
    return get_resolver(mmdb_path).resolve(ip)


def classify_ip_scope(ip: str) -> str:
    """Classify IP scope only (loopback, private, public, reserved, unknown)."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback:
            return "loopback"
        if ip_obj.is_private or ip_obj.is_link_local:
            return "private"
        if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            return "reserved"
        return "public"
    except ValueError:
        return "unknown"


# Backward compatibility with sessionlock.geolocation
def resolve_ip_context(ip: str) -> Dict[str, str]:
    """Resolve IP context compatible with sessionlock.geolocation interface."""
    result = resolve_network_context(ip)
    return {
        "ip": result["ip"],
        "scope": result["scope"],
        "country": result["country"],
        "asn": result["asn"],
        "organization": result["org"]
    }
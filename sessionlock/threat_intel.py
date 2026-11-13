"""Real-time Threat Intelligence Integration for SessionLock.

Integrates with AbuseIPDB, AlienVault OTX, custom feeds, and provides
real-time IP reputation scoring for session security decisions.
"""

from __future__ import annotations

import hashlib
import json
import time
import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


class ThreatCategory(Enum):
    """Threat intelligence categories."""
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BOT = "bot"
    SCANNER = "scanner"
    SPAM = "spam"
    TOR_EXIT = "tor_exit"
    VPN_PROXY = "vpn_proxy"
    ANONYMOUS = "anonymous"
    COMPROMISED = "compromised"
    PHISHING = "phishing"
    MALWARE = "malware"
    C2 = "command_control"
    EXPLOIT = "exploit"
    BRUTE_FORCE = "brute_force"
    CREDENTIAL_STUFFING = "credential_stuffing"


class ThreatLevel(Enum):
    """Aggregated threat level."""
    CLEAN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class ThreatIndicator:
    """Single threat intelligence indicator."""
    ip: str
    category: ThreatCategory
    confidence: float  # 0.0 - 1.0
    source: str
    first_seen: float
    last_seen: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    ttl: int = 86400  # Cache TTL in seconds


@dataclass
class IPReputation:
    """Aggregated IP reputation score."""
    ip: str
    threat_level: ThreatLevel
    risk_score: float  # 0.0 - 1.0
    categories: List[ThreatCategory]
    sources: List[str]
    indicators: List[ThreatIndicator]
    is_tor: bool = False
    is_vpn: bool = False
    is_proxy: bool = False
    is_hosting: bool = False
    country: str = ""
    asn: str = ""
    last_updated: float = field(default_factory=time.time)
    cache_expires: float = field(default_factory=lambda: time.time() + 3600)


class ThreatIntelProvider(ABC):
    """Base class for threat intelligence providers."""
    
    @abstractmethod
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        """Fetch threat indicators for IPs."""
        pass
    
    @abstractmethod
    def get_name(self) -> str:
        """Return provider name."""
        pass


class AbuseIPDBProvider(ThreatIntelProvider):
    """AbuseIPDB threat intelligence provider."""
    
    def __init__(self, api_key: str, confidence_minimum: int = 25):
        self.api_key = api_key
        self.confidence_minimum = confidence_minimum
        self.base_url = "https://api.abuseipdb.com/api/v2"
    
    def get_name(self) -> str:
        return "abuseipdb"
    
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        indicators = []
        for ip in ips:
            try:
                indicators.extend(self._check_ip(ip))
            except Exception:
                continue
        return indicators
    
    def _check_ip(self, ip: str) -> List[ThreatIndicator]:
        url = f"{self.base_url}/check?ipAddress={ip}&maxAgeInDays=30&verbose"
        req = Request(url, headers={"Key": self.api_key, "Accept": "application/json"})
        
        try:
            with urlopen(req, timeout=10) as response:
                data = json.loads(response.read().decode())
            
            result = data.get("data", {})
            abuse_score = result.get("abuseConfidenceScore", 0)
            
            if abuse_score >= self.confidence_minimum:
                categories = []
                for report in result.get("reports", []):
                    cat = report.get("categories", [])
                    for c in cat:
                        categories.append(self._map_category(c))
                
                return [ThreatIndicator(
                    ip=ip,
                    category=max(categories, key=lambda x: categories.count(x)) if categories else ThreatCategory.MALICIOUS,
                    confidence=abuse_score / 100.0,
                    source="abuseipdb",
                    first_seen=time.time(),
                    last_seen=time.time(),
                    metadata={
                        "abuse_score": abuse_score,
                        "total_reports": result.get("totalReports", 0),
                        "country": result.get("countryCode", ""),
                        "isp": result.get("isp", ""),
                        "domain": result.get("domain", ""),
                        "usage_type": result.get("usageType", ""),
                    }
                )]
        except HTTPError as e:
            if e.code == 429:
                # Rate limited
                pass
        except Exception:
            pass
        return []
    
    def _map_category(self, abuse_category: str) -> ThreatCategory:
        mapping = {
            "18": ThreatCategory.BRUTE_FORCE,
            "19": ThreatCategory.CREDENTIAL_STUFFING,
            "20": ThreatCategory.SCANNER,
            "21": ThreatCategory.MALWARE,
            "22": ThreatCategory.PHISHING,
            "23": ThreatCategory.C2,
        }
        return mapping.get(abuse_category, ThreatCategory.SUSPICIOUS)


class AlienVaultOTXProvider(ThreatIntelProvider):
    """AlienVault OTX threat intelligence provider."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://otx.alienvault.com/api/v1"
    
    def get_name(self) -> str:
        return "alienvault_otx"
    
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        indicators = []
        for ip in ips:
            try:
                indicators.extend(self._check_ip(ip))
            except Exception:
                continue
        return indicators
    
    def _check_ip(self, ip: str) -> List[ThreatIndicator]:
        url = f"{self.base_url}/indicators/IPv4/{ip}/general"
        req = Request(url, headers={"X-OTX-API-KEY": self.api_key})
        
        try:
            with urlopen(req, timeout=10) as response:
                data = json.loads(response.read().decode())
            
            pulse_info = data.get("pulse_info", {})
            pulses = pulse_info.get("pulses", [])
            
            if pulses:
                categories = set()
                for pulse in pulses:
                    for tag in pulse.get("tags", []):
                        cat = self._map_tag(tag)
                        if cat:
                            categories.add(cat)
                
                return [ThreatIndicator(
                    ip=ip,
                    category=max(categories, key=lambda x: list(categories).count(x)) if categories else ThreatCategory.MALICIOUS,
                    confidence=min(1.0, len(pulses) * 0.1),
                    source="alienvault_otx",
                    first_seen=time.time(),
                    last_seen=time.time(),
                    metadata={
                        "pulse_count": len(pulses),
                        "tags": list(set(tag for p in pulses for tag in p.get("tags", []))),
                    }
                )]
        except Exception:
            pass
        return []
    
    def _map_tag(self, tag: str) -> Optional[ThreatCategory]:
        tag_lower = tag.lower()
        mapping = {
            "malware": ThreatCategory.MALWARE,
            "botnet": ThreatCategory.BOT,
            "c2": ThreatCategory.C2,
            "phishing": ThreatCategory.PHISHING,
            "scanner": ThreatCategory.SCANNER,
            "tor": ThreatCategory.TOR_EXIT,
            "proxy": ThreatCategory.VPN_PROXY,
            "vpn": ThreatCategory.VPN_PROXY,
            "exploit": ThreatCategory.EXPLOIT,
            "bruteforce": ThreatCategory.BRUTE_FORCE,
        }
        for key, cat in mapping.items():
            if key in tag_lower:
                return cat
        return None


class CustomFeedProvider(ThreatIntelProvider):
    """Custom threat intelligence feed (JSON/CSV from URL)."""
    
    def __init__(self, feed_url: str, name: str, format: str = "json"):
        self.feed_url = feed_url
        self.name = name
        self.format = format
        self._cache: Dict[str, List[ThreatIndicator]] = {}
        self._cache_time = 0
        self.cache_ttl = 3600
    
    def get_name(self) -> str:
        return self.name
    
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        # Load feed if cache expired
        if time.time() - self._cache_time > self.cache_ttl:
            self._load_feed()
        
        indicators = []
        ip_set = set(ips)
        for ip in ip_set:
            if ip in self._cache:
                indicators.extend(self._cache[ip])
        return indicators
    
    def _load_feed(self):
        try:
            req = Request(self.feed_url, headers={"User-Agent": "SessionLock-ThreatIntel/1.0"})
            with urlopen(req, timeout=30) as response:
                content = response.read().decode()
            
            if self.format == "json":
                data = json.loads(content)
                self._parse_json(data)
            elif self.format == "csv":
                self._parse_csv(content)
            
            self._cache_time = time.time()
        except Exception:
            pass
    
    def _parse_json(self, data: Any):
        self._cache = {}
        if isinstance(data, list):
            for item in data:
                ip = item.get("ip") or item.get("address") or item.get("indicator")
                if ip:
                    cat_str = item.get("category", "malicious").lower()
                    cat = getattr(ThreatCategory, cat_str.upper(), ThreatCategory.MALICIOUS)
                    conf = float(item.get("confidence", 0.8))
                    if ip not in self._cache:
                        self._cache[ip] = []
                    self._cache[ip].append(ThreatIndicator(
                        ip=ip,
                        category=cat,
                        confidence=conf,
                        source=self.name,
                        first_seen=time.time(),
                        last_seen=time.time(),
                        metadata=item,
                    ))
    
    def _parse_csv(self, content: str):
        self._cache = {}
        lines = content.strip().split("\n")
        if not lines:
            return
        headers = lines[0].split(",")
        for line in lines[1:]:
            parts = line.split(",")
            if len(parts) >= 2:
                ip = parts[0].strip()
                cat_str = parts[1].strip().lower()
                cat = getattr(ThreatCategory, cat_str.upper(), ThreatCategory.MALICIOUS)
                conf = float(parts[2]) if len(parts) > 2 else 0.8
                if ip not in self._cache:
                    self._cache[ip] = []
                self._cache[ip].append(ThreatIndicator(
                    ip=ip, category=cat, confidence=conf,
                    source=self.name, first_seen=time.time(), last_seen=time.time(),
                ))


class TorExitNodeProvider(ThreatIntelProvider):
    """Tor exit node detection via public lists."""
    
    def __init__(self):
        self.tor_ips: Set[str] = set()
        self._last_update = 0
        self.update_interval = 3600
    
    def get_name(self) -> str:
        return "tor_exit_nodes"
    
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        if time.time() - self._last_update > self.update_interval:
            self._update_tor_list()
        
        indicators = []
        for ip in ips:
            if ip in self.tor_ips:
                indicators.append(ThreatIndicator(
                    ip=ip,
                    category=ThreatCategory.TOR_EXIT,
                    confidence=1.0,
                    source="tor_exit_nodes",
                    first_seen=time.time(),
                    last_seen=time.time(),
                ))
        return indicators
    
    def _update_tor_list(self):
        try:
            # Tor Project official exit node list
            urls = [
                "https://check.torproject.org/torbulkexitlist",
                "https://www.dan.me.uk/torlist/",
            ]
            for url in urls:
                try:
                    req = Request(url, headers={"User-Agent": "SessionLock-ThreatIntel/1.0"})
                    with urlopen(req, timeout=15) as response:
                        content = response.read().decode()
                    for line in content.split("\n"):
                        ip = line.strip()
                        if ip and self._is_valid_ip(ip):
                            self.tor_ips.add(ip)
                except Exception:
                    continue
            self._last_update = time.time()
        except Exception:
            pass
    
    def _is_valid_ip(self, ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False


class VPNDetectionProvider(ThreatIntelProvider):
    """VPN/Proxy/Hosting detection via IP ranges."""
    
    def __init__(self):
        self.vpn_ranges: List[ipaddress.IPv4Network] = []
        self.proxy_ranges: List[ipaddress.IPv4Network] = []
        self.hosting_ranges: List[ipaddress.IPv4Network] = []
        self._last_update = 0
        self.update_interval = 86400
    
    def get_name(self) -> str:
        return "vpn_proxy_detection"
    
    def fetch_indicators(self, ips: List[str]) -> List[ThreatIndicator]:
        if time.time() - self._last_update > self.update_interval:
            self._load_ranges()
        
        indicators = []
        for ip_str in ips:
            try:
                ip = ipaddress.ip_address(ip_str)
                for net in self.vpn_ranges:
                    if ip in net:
                        indicators.append(ThreatIndicator(
                            ip=ip_str, category=ThreatCategory.VPN_PROXY, confidence=0.9,
                            source="vpn_detection", first_seen=time.time(), last_seen=time.time(),
                        ))
                        break
                for net in self.proxy_ranges:
                    if ip in net:
                        indicators.append(ThreatIndicator(
                            ip=ip_str, category=ThreatCategory.VPN_PROXY, confidence=0.8,
                            source="proxy_detection", first_seen=time.time(), last_seen=time.time(),
                        ))
                        break
                for net in self.hosting_ranges:
                    if ip in net:
                        indicators.append(ThreatIndicator(
                            ip=ip_str, category=ThreatCategory.ANONYMOUS, confidence=0.7,
                            source="hosting_detection", first_seen=time.time(), last_seen=time.time(),
                        ))
                        break
            except ValueError:
                continue
        return indicators
    
    def _load_ranges(self):
        # Known VPN/Proxy/Hosting ASN ranges (simplified - use IP2Proxy or similar in production)
        known_vpn_asns = [
            "AS16509",  # Amazon
            "AS13335",  # Cloudflare
            "AS15169",  # Google
            "AS14618",  # Azure
            "AS8075",   # Microsoft
        ]
        # In production, load from IP2Location/IP2Proxy database
        self._last_update = time.time()


class ThreatIntelEngine:
    """Orchestrates multiple threat intelligence providers."""
    
    def __init__(
        self,
        providers: List[ThreatIntelProvider],
        cache_ttl: int = 3600,
        redis_url: Optional[str] = None,
    ):
        self.providers = providers
        self.cache_ttl = cache_ttl
        self.redis_client = None
        if redis_url and REDIS_AVAILABLE:
            try:
                self.redis_client = redis.from_url(redis_url, decode_responses=True)
            except Exception:
                pass
        self._memory_cache: Dict[str, IPReputation] = {}
    
    def check_ip(self, ip: str) -> IPReputation:
        """Check single IP reputation."""
        return self.check_ips([ip])[0] if self.check_ips([ip]) else IPReputation(
            ip=ip, threat_level=ThreatLevel.CLEAN, risk_score=0.0,
            categories=[], sources=[], indicators=[]
        )
    
    def check_ips(self, ips: List[str]) -> List[IPReputation]:
        """Check multiple IPs with caching."""
        results = []
        uncached_ips = []
        
        # Check cache first
        for ip in ips:
            cached = self._get_cached(ip)
            if cached:
                results.append(cached)
            else:
                uncached_ips.append(ip)
        
        # Fetch for uncached IPs
        if uncached_ips:
            fresh_results = self._fetch_fresh(uncached_ips)
            results.extend(fresh_results)
            # Cache fresh results
            for rep in fresh_results:
                self._cache(rep)
        
        # Sort to match input order
        ip_to_rep = {r.ip: r for r in results}
        return [ip_to_rep.get(ip, IPReputation(ip=ip, threat_level=ThreatLevel.CLEAN, risk_score=0.0, categories=[], sources=[], indicators=[])) for ip in ips]
    
    def _fetch_fresh(self, ips: List[str]) -> List[IPReputation]:
        """Fetch fresh reputation from all providers."""
        all_indicators: Dict[str, List[ThreatIndicator]] = {ip: [] for ip in ips}
        
        for provider in self.providers:
            try:
                indicators = provider.fetch_indicators(ips)
                for ind in indicators:
                    all_indicators[ind.ip].append(ind)
            except Exception:
                continue
        
        results = []
        for ip, indicators in all_indicators.items():
            results.append(self._aggregate(ip, indicators))
        return results
    
    def _aggregate(self, ip: str, indicators: List[ThreatIndicator]) -> IPReputation:
        """Aggregate indicators into reputation score."""
        if not indicators:
            return IPReputation(
                ip=ip, threat_level=ThreatLevel.CLEAN, risk_score=0.0,
                categories=[], sources=[], indicators=[]
            )
        
        # Calculate weighted risk score
        total_weight = 0.0
        weighted_score = 0.0
        categories = set()
        sources = set()
        
        category_weights = {
            ThreatCategory.MALICIOUS: 1.0,
            ThreatCategory.C2: 1.0,
            ThreatCategory.MALWARE: 0.95,
            ThreatCategory.EXPLOIT: 0.95,
            ThreatCategory.PHISHING: 0.9,
            ThreatCategory.CREDENTIAL_STUFFING: 0.85,
            ThreatCategory.BRUTE_FORCE: 0.85,
            ThreatCategory.BOT: 0.8,
            ThreatCategory.SCANNER: 0.7,
            ThreatCategory.TOR_EXIT: 0.85,
            ThreatCategory.VPN_PROXY: 0.5,
            ThreatCategory.ANONYMOUS: 0.4,
            ThreatCategory.SUSPICIOUS: 0.3,
            ThreatCategory.COMPROMISED: 0.9,
        }
        
        for ind in indicators:
            weight = category_weights.get(ind.category, 0.5) * ind.confidence
            weighted_score += weight
            total_weight += weight
            categories.add(ind.category)
            sources.add(ind.source)
        
        risk_score = min(1.0, weighted_score / max(1.0, total_weight) * len(indicators) * 0.3)
        
        # Determine threat level
        if risk_score >= 0.8:
            threat_level = ThreatLevel.CRITICAL
        elif risk_score >= 0.6:
            threat_level = ThreatLevel.HIGH
        elif risk_score >= 0.4:
            threat_level = ThreatLevel.MEDIUM
        elif risk_score >= 0.2:
            threat_level = ThreatLevel.LOW
        else:
            threat_level = ThreatLevel.CLEAN
        
        # Check special categories
        is_tor = ThreatCategory.TOR_EXIT in categories
        is_vpn = ThreatCategory.VPN_PROXY in categories
        
        return IPReputation(
            ip=ip,
            threat_level=threat_level,
            risk_score=risk_score,
            categories=list(categories),
            sources=list(sources),
            indicators=indicators,
            is_tor=is_tor,
            is_vpn=is_vpn,
        )
    
    def _get_cached(self, ip: str) -> Optional[IPReputation]:
        if self.redis_client:
            try:
                data = self.redis_client.get(f"threatintel:{ip}")
                if data:
                    return IPReputation(**json.loads(data))
            except Exception:
                pass
        return self._memory_cache.get(ip)
    
    def _cache(self, rep: IPReputation):
        rep.cache_expires = time.time() + self.cache_ttl
        if self.redis_client:
            try:
                self.redis_client.setex(
                    f"threatintel:{rep.ip}",
                    self.cache_ttl,
                    json.dumps(rep.__dict__, default=str)
                )
            except Exception:
                pass
        self._memory_cache[rep.ip] = rep
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            "providers": [p.get_name() for p in self.providers],
            "cache_size": len(self._memory_cache),
            "redis_connected": self.redis_client is not None,
        }


def create_default_engine(
    abuseipdb_key: Optional[str] = None,
    alienvault_key: Optional[str] = None,
    custom_feeds: Optional[List[Dict]] = None,
    redis_url: Optional[str] = None,
) -> ThreatIntelEngine:
    """Create threat intel engine with default providers."""
    providers = [
        TorExitNodeProvider(),
        VPNDetectionProvider(),
    ]
    
    if abuseipdb_key:
        providers.append(AbuseIPDBProvider(abuseipdb_key))
    
    if alienvault_key:
        providers.append(AlienVaultOTXProvider(alienvault_key))
    
    if custom_feeds:
        for feed in custom_feeds:
            providers.append(CustomFeedProvider(
                feed["url"], feed["name"], feed.get("format", "json")
            ))
    
    return ThreatIntelEngine(providers, redis_url=redis_url)
"""Advanced Device Fingerprinting for SessionLock.

Implements JA3/JA4 TLS fingerprinting, Client Hints parsing, Canvas fingerprinting,
and behavioral biometrics for cryptographic device binding.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import user_agents
    USER_AGENTS_AVAILABLE = True
except ImportError:
    USER_AGENTS_AVAILABLE = False


@dataclass
class TLSFingerprint:
    """JA3/JA4 TLS Client Hello fingerprint."""
    ja3: str
    ja3_full: str
    ja4: str
    ja4_r: str  # Reverse (server)
    tls_version: str
    cipher_suites: List[str]
    extensions: List[int]
    elliptic_curves: List[int]
    elliptic_curve_formats: List[int]
    signature_algorithms: List[str]
    alpn: List[str]
    raw_client_hello: Optional[bytes] = None


@dataclass
class ClientHints:
    """HTTP Client Hints (Sec-CH-UA-*)."""
    ua: str
    platform: str
    platform_version: str
    architecture: str
    mobile: bool
    model: str
    ua_full_version: str
    ua_version: List[str]
    brands: List[Dict[str, str]]
    prefers_color_scheme: Optional[str] = None
    reduced_motion: Optional[str] = None
    viewport_width: Optional[int] = None
    viewport_height: Optional[int] = None
    device_memory: Optional[int] = None
    hardware_concurrency: Optional[int] = None


@dataclass
class CanvasFingerprint:
    """Canvas fingerprinting result."""
    fingerprint: str
    hash: str
    webgl_vendor: str
    webgl_renderer: str
    webgl_version: str
    extensions: List[str]
    parameters: Dict[str, Any]


@dataclass
class AudioFingerprint:
    """AudioContext fingerprinting."""
    fingerprint: str
    hash: str
    sample_rate: float
    channel_count: int
    latency: float


@dataclass
class BehavioralBiometrics:
    """Behavioral biometrics from client interactions."""
    typing_rhythm: Dict[str, float] = field(default_factory=dict)  # key -> avg dwell time
    mouse_dynamics: Dict[str, float] = field(default_factory=dict)  # velocity, acceleration, jerk
    touch_patterns: Dict[str, float] = field(default_factory=dict)  # pressure, area, duration
    scroll_behavior: Dict[str, float] = field(default_factory=dict)
    interaction_timestamps: List[float] = field(default_factory=list)


@dataclass
class DeviceFingerprint:
    """Complete device fingerprint."""
    # Core identifiers
    device_id: str  # Stable hash of all components
    session_id: str  # Per-session identifier
    
    # Components
    tls: Optional[TLSFingerprint] = None
    client_hints: Optional[ClientHints] = None
    canvas: Optional[CanvasFingerprint] = None
    audio: Optional[AudioFingerprint] = None
    behavioral: Optional[BehavioralBiometrics] = None
    
    # Derived signals
    user_agent: str = ""
    ua_parsed: Dict[str, Any] = field(default_factory=dict)
    screen_resolution: str = ""
    timezone: str = ""
    language: str = ""
    plugins: List[str] = field(default_factory=list)
    fonts: List[str] = field(default_factory=list)
    webgl_params: Dict[str, Any] = field(default_factory=dict)
    battery: Dict[str, Any] = field(default_factory=dict)
    network: Dict[str, Any] = field(default_factory=dict)
    
    # Trust signals
    is_consistent: bool = True
    consistency_score: float = 1.0
    anomaly_flags: List[str] = field(default_factory=list)
    
    # Metadata
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    observation_count: int = 1


class DeviceFingerprinter:
    """Server-side device fingerprinting orchestrator."""
    
    def __init__(self, store=None):
        self.store = store
        self._ja3_cache: Dict[str, TLSFingerprint] = {}
    
    def extract_from_request(
        self,
        request,
        client_data: Optional[Dict[str, Any]] = None,
    ) -> DeviceFingerprint:
        """Extract device fingerprint from HTTP request + optional client-side data."""
        
        # TLS Fingerprint (from server-observed connection)
        tls_fp = self._extract_tls_fingerprint(request)
        
        # Client Hints (from headers)
        client_hints = self._extract_client_hints(request)
        
        # User-Agent parsing
        ua_string = request.headers.get("User-Agent", "")
        ua_parsed = self._parse_user_agent(ua_string)
        
        # Build base fingerprint
        fp = DeviceFingerprint(
            device_id="",  # Will be computed
            session_id=self._get_or_create_session_id(request),
            tls=tls_fp,
            client_hints=client_hints,
            user_agent=ua_string,
            ua_parsed=ua_parsed,
            screen_resolution=client_data.get("screenResolution", "") if client_data else "",
            timezone=client_data.get("timezone", "") if client_data else "",
            language=client_data.get("language", "") if client_data else "",
            plugins=client_data.get("plugins", []) if client_data else [],
            fonts=client_data.get("fonts", []) if client_data else [],
            webgl_params=client_data.get("webgl", {}) if client_data else {},
            battery=client_data.get("battery", {}) if client_data else {},
            network=client_data.get("network", {}) if client_data else {},
        )
        
        # Process client-side fingerprints if provided
        if client_data:
            if "canvas" in client_data:
                fp.canvas = self._parse_canvas_fingerprint(client_data["canvas"])
            if "audio" in client_data:
                fp.audio = self._parse_audio_fingerprint(client_data["audio"])
            if "behavioral" in client_data:
                fp.behavioral = self._parse_behavioral_biometrics(client_data["behavioral"])
        
        # Compute stable device ID
        fp.device_id = self._compute_device_id(fp)
        
        # Verify consistency with stored fingerprint
        if self.store:
            stored = self.store.get_fingerprint(fp.device_id)
            if stored:
                fp.is_consistent, fp.consistency_score, fp.anomaly_flags = self._verify_consistency(fp, stored)
                # Update last seen
                stored.last_seen = time.time()
                stored.observation_count += 1
                self.store.save_fingerprint(stored)
            else:
                self.store.save_fingerprint(fp)
        
        return fp
    
    def _extract_tls_fingerprint(self, request) -> Optional[TLSFingerprint]:
        """Extract JA3/JA4 fingerprint from TLS connection."""
        # Check for pre-computed fingerprint in environ (set by reverse proxy)
        ja3 = request.environ.get("HTTP_X_JA3_FINGERPRINT") or request.environ.get("ja3")
        ja4 = request.environ.get("HTTP_X_JA4_FINGERPRINT") or request.environ.get("ja4")
        
        if ja3 and ja4:
            return TLSFingerprint(
                ja3=ja3,
                ja3_full=ja3,
                ja4=ja4,
                ja4_r="",
                tls_version=request.environ.get("SSL_PROTOCOL", "Unknown"),
                cipher_suites=[],
                extensions=[],
                elliptic_curves=[],
                elliptic_curve_formats=[],
                signature_algorithms=[],
                alpn=[],
            )
        
        # Try to parse from raw Client Hello if available (requires TLS termination at app)
        tls_socket = request.environ.get("werkzeug.socket")
        if tls_socket and hasattr(tls_socket, "getpeercert"):
            # This is limited - full JA3 requires raw Client Hello capture
            # In production, use nginx/nginx-plus with ngx_http_ssl_module or similar
            pass
        
        return None
    
    def _extract_client_hints(self, request) -> Optional[ClientHints]:
        """Extract Client Hints from Sec-CH-UA-* headers."""
        hints = {}
        for key, value in request.headers.items():
            if key.lower().startswith("sec-ch-ua"):
                hints[key.lower()] = value
        
        if not hints:
            return None
        
        # Parse structured hints
        brands = []
        if "sec-ch-ua" in hints:
            try:
                brands = json.loads(hints["sec-ch-ua"])
            except Exception:
                pass
        
        return ClientHints(
            ua=hints.get("sec-ch-ua", ""),
            platform=hints.get("sec-ch-ua-platform", "").strip('"'),
            platform_version=hints.get("sec-ch-ua-platform-version", "").strip('"'),
            architecture=hints.get("sec-ch-ua-arch", "").strip('"'),
            mobile=hints.get("sec-ch-ua-mobile", "").strip('"') == "?1",
            model=hints.get("sec-ch-ua-model", "").strip('"'),
            ua_full_version=hints.get("sec-ch-ua-full-version", "").strip('"'),
            ua_version=hints.get("sec-ch-ua-full-version-list", "").strip('"').split(",") if "sec-ch-ua-full-version-list" in hints else [],
            brands=brands,
            prefers_color_scheme=request.headers.get("sec-ch-prefers-color-scheme"),
            reduced_motion=request.headers.get("sec-ch-prefers-reduced-motion"),
            viewport_width=int(request.headers.get("sec-ch-viewport-width", 0)) or None,
            viewport_height=int(request.headers.get("sec-ch-viewport-height", 0)) or None,
            device_memory=int(request.headers.get("sec-ch-device-memory", 0)) or None,
            hardware_concurrency=int(request.headers.get("sec-ch-hardware-concurrency", 0)) or None,
        )
    
    def _parse_user_agent(self, ua_string: str) -> Dict[str, Any]:
        """Parse User-Agent using ua-parser."""
        if USER_AGENTS_AVAILABLE and ua_string:
            try:
                parsed = user_agents.parse(ua_string)
                return {
                    "browser": {
                        "family": parsed.browser.family,
                        "version": parsed.browser.version_string,
                        "major": parsed.browser.version[0] if parsed.browser.version else 0,
                    },
                    "os": {
                        "family": parsed.os.family,
                        "version": parsed.os.version_string,
                    },
                    "device": {
                        "family": parsed.device.family,
                        "brand": parsed.device.brand,
                        "model": parsed.device.model,
                        "is_mobile": parsed.is_mobile,
                        "is_tablet": parsed.is_tablet,
                        "is_pc": parsed.is_pc,
                        "is_bot": parsed.is_bot,
                    },
                }
            except Exception:
                pass
        return {"raw": ua_string}
    
    def _get_or_create_session_id(self, request) -> str:
        """Get or create session identifier."""
        session_cookie = request.cookies.get("sessionlock_fp_session")
        if session_cookie:
            return session_cookie
        return hashlib.sha256(secrets.token_bytes(32)).hexdigest()[:32]
    
    def _parse_canvas_fingerprint(self, data: Dict) -> CanvasFingerprint:
        """Parse client-side canvas fingerprint."""
        fp_str = json.dumps(data, sort_keys=True)
        return CanvasFingerprint(
            fingerprint=fp_str,
            hash=hashlib.sha256(fp_str.encode()).hexdigest()[:32],
            webgl_vendor=data.get("webglVendor", ""),
            webgl_renderer=data.get("webglRenderer", ""),
            webgl_version=data.get("webglVersion", ""),
            extensions=data.get("extensions", []),
            parameters=data.get("parameters", {}),
        )
    
    def _parse_audio_fingerprint(self, data: Dict) -> AudioFingerprint:
        """Parse client-side audio fingerprint."""
        fp_str = json.dumps(data, sort_keys=True)
        return AudioFingerprint(
            fingerprint=fp_str,
            hash=hashlib.sha256(fp_str.encode()).hexdigest()[:32],
            sample_rate=data.get("sampleRate", 0),
            channel_count=data.get("channelCount", 0),
            latency=data.get("latency", 0),
        )
    
    def _parse_behavioral_biometrics(self, data: Dict) -> BehavioralBiometrics:
        """Parse client-side behavioral biometrics."""
        return BehavioralBiometrics(
            typing_rhythm=data.get("typing", {}),
            mouse_dynamics=data.get("mouse", {}),
            touch_patterns=data.get("touch", {}),
            scroll_behavior=data.get("scroll", {}),
            interaction_timestamps=data.get("timestamps", []),
        )
    
    def _compute_device_id(self, fp: DeviceFingerprint) -> str:
        """Compute stable device identifier from fingerprint components."""
        components = []
        
        # High-stability signals (hardware-bound)
        if fp.tls and fp.tls.ja3:
            components.append(f"ja3:{fp.tls.ja3}")
        if fp.tls and fp.tls.ja4:
            components.append(f"ja4:{fp.tls.ja4}")
        if fp.canvas:
            components.append(f"canvas:{fp.canvas.hash}")
        if fp.audio:
            components.append(f"audio:{fp.audio.hash}")
        
        # Medium-stability signals
        if fp.client_hints:
            ch = fp.client_hints
            components.append(f"platform:{ch.platform}:{ch.platform_version}:{ch.architecture}")
            components.append(f"brands:{json.dumps(ch.brands, sort_keys=True)}")
        
        # UA family (not full string)
        if fp.ua_parsed:
            browser = fp.ua_parsed.get("browser", {})
            os = fp.ua_parsed.get("os", {})
            device = fp.ua_parsed.get("device", {})
            components.append(f"ua:{browser.get('family','')}:{os.get('family','')}:{device.get('family','')}")
        
        # Stable hash
        combined = "|".join(sorted(components))
        return hashlib.sha256(combined.encode()).hexdigest()[:32]
    
    def _verify_consistency(
        self, current: DeviceFingerprint, stored: DeviceFingerprint
    ) -> Tuple[bool, float, List[str]]:
        """Verify fingerprint consistency against stored baseline."""
        flags = []
        score = 1.0
        
        # TLS consistency (highest trust)
        if current.tls and stored.tls:
            if current.tls.ja3 != stored.tls.ja3:
                flags.append("tls_ja3_mismatch")
                score -= 0.3
            if current.tls.ja4 != stored.tls.ja4:
                flags.append("tls_ja4_mismatch")
                score -= 0.2
        
        # Canvas consistency
        if current.canvas and stored.canvas:
            if current.canvas.hash != stored.canvas.hash:
                flags.append("canvas_mismatch")
                score -= 0.25
        
        # Audio consistency
        if current.audio and stored.audio:
            if current.audio.hash != stored.audio.hash:
                flags.append("audio_mismatch")
                score -= 0.15
        
        # Client Hints consistency
        if current.client_hints and stored.client_hints:
            ch_c = current.client_hints
            ch_s = stored.client_hints
            if ch_c.platform != ch_s.platform:
                flags.append("platform_mismatch")
                score -= 0.1
            if ch_c.architecture != ch_s.architecture:
                flags.append("architecture_mismatch")
                score -= 0.1
        
        # UA family consistency
        if current.ua_parsed and stored.ua_parsed:
            curr_browser = current.ua_parsed.get("browser", {}).get("family", "")
            stored_browser = stored.ua_parsed.get("browser", {}).get("family", "")
            if curr_browser and stored_browser and curr_browser != stored_browser:
                flags.append("browser_family_mismatch")
                score -= 0.2
        
        is_consistent = score >= 0.7
        return is_consistent, max(0.0, score), flags


class DeviceFingerprintStore:
    """SQLite storage for device fingerprints."""
    
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._init_db()
    
    def _init_db(self):
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS device_fingerprints (
                    device_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    tls_ja3 TEXT,
                    tls_ja4 TEXT,
                    client_hints TEXT,
                    canvas_hash TEXT,
                    audio_hash TEXT,
                    ua_parsed TEXT,
                    screen_resolution TEXT,
                    timezone TEXT,
                    language TEXT,
                    plugins TEXT,
                    fonts TEXT,
                    webgl_params TEXT,
                    battery TEXT,
                    network TEXT,
                    behavioral TEXT,
                    is_consistent INTEGER NOT NULL DEFAULT 1,
                    consistency_score REAL NOT NULL DEFAULT 1.0,
                    anomaly_flags TEXT NOT NULL DEFAULT '[]',
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    observation_count INTEGER NOT NULL DEFAULT 1
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fp_session ON device_fingerprints(session_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fp_last_seen ON device_fingerprints(last_seen)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fp_consistent ON device_fingerprints(is_consistent)")
    
    def save_fingerprint(self, fp: DeviceFingerprint) -> bool:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO device_fingerprints (
                        device_id, session_id, tls_ja3, tls_ja4, client_hints,
                        canvas_hash, audio_hash, ua_parsed, screen_resolution,
                        timezone, language, plugins, fonts, webgl_params,
                        battery, network, behavioral, is_consistent,
                        consistency_score, anomaly_flags, first_seen, last_seen, observation_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id) DO UPDATE SET
                        session_id = excluded.session_id,
                        tls_ja3 = excluded.tls_ja3,
                        tls_ja4 = excluded.tls_ja4,
                        client_hints = excluded.client_hints,
                        canvas_hash = excluded.canvas_hash,
                        audio_hash = excluded.audio_hash,
                        ua_parsed = excluded.ua_parsed,
                        screen_resolution = excluded.screen_resolution,
                        timezone = excluded.timezone,
                        language = excluded.language,
                        plugins = excluded.plugins,
                        fonts = excluded.fonts,
                        webgl_params = excluded.webgl_params,
                        battery = excluded.battery,
                        network = excluded.network,
                        behavioral = excluded.behavioral,
                        is_consistent = excluded.is_consistent,
                        consistency_score = excluded.consistency_score,
                        anomaly_flags = excluded.anomaly_flags,
                        last_seen = excluded.last_seen,
                        observation_count = excluded.observation_count
                """, (
                    fp.device_id, fp.session_id,
                    fp.tls.ja3 if fp.tls else None,
                    fp.tls.ja4 if fp.tls else None,
                    json.dumps(fp.client_hints.__dict__) if fp.client_hints else None,
                    fp.canvas.hash if fp.canvas else None,
                    fp.audio.hash if fp.audio else None,
                    json.dumps(fp.ua_parsed),
                    fp.screen_resolution, fp.timezone, fp.language,
                    json.dumps(fp.plugins), json.dumps(fp.fonts),
                    json.dumps(fp.webgl_params), json.dumps(fp.battery),
                    json.dumps(fp.network),
                    json.dumps(fp.behavioral.__dict__) if fp.behavioral else None,
                    1 if fp.is_consistent else 0,
                    fp.consistency_score,
                    json.dumps(fp.anomaly_flags),
                    fp.first_seen, fp.last_seen, fp.observation_count,
                ))
            return True
        except Exception:
            return False
    
    def get_fingerprint(self, device_id: str) -> Optional[DeviceFingerprint]:
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT * FROM device_fingerprints WHERE device_id = ?", (device_id,)
                ).fetchone()
            if not row:
                return None
            
            fp = DeviceFingerprint(
                device_id=row["device_id"],
                session_id=row["session_id"],
                ua_parsed=json.loads(row["ua_parsed"]),
                screen_resolution=row["screen_resolution"] or "",
                timezone=row["timezone"] or "",
                language=row["language"] or "",
                plugins=json.loads(row["plugins"]),
                fonts=json.loads(row["fonts"]),
                webgl_params=json.loads(row["webgl_params"]),
                battery=json.loads(row["battery"]),
                network=json.loads(row["network"]),
                is_consistent=bool(row["is_consistent"]),
                consistency_score=row["consistency_score"],
                anomaly_flags=json.loads(row["anomaly_flags"]),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                observation_count=row["observation_count"],
            )
            
            # Reconstruct nested objects
            if row["tls_ja3"] or row["tls_ja4"]:
                fp.tls = TLSFingerprint(
                    ja3=row["tls_ja3"] or "",
                    ja3_full=row["tls_ja3"] or "",
                    ja4=row["tls_ja4"] or "",
                    ja4_r="",
                    tls_version="",
                    cipher_suites=[],
                    extensions=[],
                    elliptic_curves=[],
                    elliptic_curve_formats=[],
                    signature_algorithms=[],
                    alpn=[],
                )
            
            if row["client_hints"]:
                ch_data = json.loads(row["client_hints"])
                fp.client_hints = ClientHints(**ch_data)
            
            if row["canvas_hash"]:
                fp.canvas = CanvasFingerprint(
                    fingerprint="", hash=row["canvas_hash"],
                    webgl_vendor="", webgl_renderer="", webgl_version="",
                    extensions=[], parameters={}
                )
            
            if row["audio_hash"]:
                fp.audio = AudioFingerprint(
                    fingerprint="", hash=row["audio_hash"],
                    sample_rate=0, channel_count=0, latency=0
                )
            
            if row["behavioral"]:
                bh_data = json.loads(row["behavioral"])
                fp.behavioral = BehavioralBiometrics(**bh_data)
            
            return fp
        except Exception:
            return None
    
    def get_fingerprints_by_session(self, session_id: str) -> List[DeviceFingerprint]:
        import sqlite3
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT device_id FROM device_fingerprints WHERE session_id = ?", (session_id,)
            ).fetchall()
        return [self.get_fingerprint(r["device_id"]) for r in rows if self.get_fingerprint(r["device_id"])]
    
    def cleanup_old_fingerprints(self, max_age_days: int = 90) -> int:
        import sqlite3
        import time
        cutoff = time.time() - (max_age_days * 86400)
        with sqlite3.connect(self.database_path) as conn:
            cursor = conn.execute(
                "DELETE FROM device_fingerprints WHERE last_seen < ?", (cutoff,)
            )
        return cursor.rowcount
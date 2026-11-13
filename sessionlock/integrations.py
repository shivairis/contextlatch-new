"""Security Integrations for SessionLock.

Provides connectors for SIEM, SOAR, ticketing, and notification systems:
- Splunk, Elastic, Datadog, Sumo Logic
- PagerDuty, Opsgenie, VictorOps
- Jira, ServiceNow, GitHub Issues
- Slack, Microsoft Teams, Email
- Webhook delivery with retry/backoff
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urljoin

import aiohttp


class EventSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(Enum):
    SESSION_START = "session_start"
    SESSION_END = "session_end"
    STEP_UP_REQUIRED = "step_up_required"
    SESSION_REVOKED = "session_revoked"
    ANOMALY_DETECTED = "anomaly_detected"
    THREAT_INTEL_MATCH = "threat_intel_match"
    DEVICE_NEW = "device_new"
    DEVICE_UNTRUSTED = "device_untrusted"
    GEO_ANOMALY = "geo_anomaly"
    BRUTE_FORCE = "brute_force"
    ACCOUNT_TAKEOVER = "account_takeover"
    POLICY_VIOLATION = "policy_violation"
    MODEL_DRIFT = "model_drift"
    SYSTEM_ALERT = "system_alert"


@dataclass
class SecurityEvent:
    """Standardized security event."""
    event_id: str
    timestamp: float
    category: EventCategory
    severity: EventSeverity
    organization_id: str
    user_id: str
    session_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    country: Optional[str] = None
    asn: Optional[str] = None
    risk_score: float = 0.0
    decision: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "timestamp_iso": datetime.fromtimestamp(self.timestamp).isoformat(),
            "category": self.category.value,
            "severity": self.severity.value,
            "organization_id": self.organization_id,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "country": self.country,
            "asn": self.asn,
            "risk_score": self.risk_score,
            "decision": self.decision,
            "details": self.details,
            "tags": self.tags,
        }
    
    def to_cef(self) -> str:
        """Convert to Common Event Format (CEF)."""
        cef = (
            f"CEF:0|SessionLock|ContextLatch|1.0|{self.category.value}|"
            f"{self.category.name}|{self.severity.value.upper()}|"
            f"eventId={self.event_id} "
            f"rt={int(self.timestamp * 1000)} "
            f"dvc=SessionLock "
            f"dvchost={self.organization_id} "
            f"suser={self.user_id} "
            f"src={self.ip_address or 'unknown'} "
            f"cs1={self.session_id or 'none'} "
            f"cs1Label=sessionId "
            f"cs2={self.country or 'unknown'} "
            f"cs2Label=country "
            f"cs3={self.asn or 'unknown'} "
            f"cs3Label=asn "
            f"cs4={self.decision or 'none'} "
            f"cs4Label=decision "
            f"flexNumber1={self.risk_score} "
            f"flexNumber1Label=riskScore"
        )
        return cef
    
    def to_leef(self) -> str:
        """Convert to Log Event Extended Format (LEEF)."""
        leef = (
            f"LEEF:2.0|SessionLock|ContextLatch|1.0|{self.category.value}|"
            f"eventId={self.event_id}\t"
            f"devTime={int(self.timestamp * 1000)}\t"
            f"dvc=SessionLock\t"
            f"dvcHost={self.organization_id}\t"
            f"usrName={self.user_id}\t"
            f"src={self.ip_address or 'unknown'}\t"
            f"sessionId={self.session_id or 'none'}\t"
            f"country={self.country or 'unknown'}\t"
            f"asn={self.asn or 'unknown'}\t"
            f"decision={self.decision or 'none'}\t"
            f"riskScore={self.risk_score}"
        )
        return leef


class IntegrationBase(ABC):
    """Base class for all integrations."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        self.name = name
        self.config = config
        self.enabled = config.get("enabled", True)
        self.rate_limit = config.get("rate_limit", 100)  # per minute
        self._request_times: deque = deque(maxlen=1000)
        self._failure_count = 0
        self._circuit_open = False
        self._last_failure = 0
    
    @abstractmethod
    async def send_event(self, event: SecurityEvent) -> bool:
        """Send event to integration target."""
        pass
    
    @abstractmethod
    async def test_connection(self) -> bool:
        """Test integration connectivity."""
        pass
    
    def _check_rate_limit(self) -> bool:
        now = time.time()
        # Remove old entries
        while self._request_times and now - self._request_times[0] > 60:
            self._request_times.popleft()
        return len(self._request_times) < self.rate_limit
    
    def _record_request(self):
        self._request_times.append(time.time())
    
    def _record_failure(self):
        self._failure_count += 1
        self._last_failure = time.time()
        if self._failure_count >= 5:
            self._circuit_open = True
    
    def _record_success(self):
        self._failure_count = 0
        self._circuit_open = False
    
    def _should_retry(self) -> bool:
        if not self._circuit_open:
            return True
        # Circuit breaker: retry after 5 minutes
        return time.time() - self._last_failure > 300


class WebhookIntegration(IntegrationBase):
    """Generic webhook delivery with HMAC signing and retry logic."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.url = config.get("url")
        self.secret = config.get("secret", "")
        self.format = config.get("format", "json")  # json, cef, leef
        self.timeout = config.get("timeout", 10)
        self.max_retries = config.get("max_retries", 3)
        self.retry_backoff = config.get("retry_backoff", 2)
        self.headers = config.get("headers", {})
        self.custom_transform: Optional[Callable[[SecurityEvent], Dict]] = None
    
    def set_transform(self, func: Callable[[SecurityEvent], Dict]):
        """Set custom payload transformer."""
        self.custom_transform = func
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.url:
            return False
        
        if not self._check_rate_limit():
            return False
        
        if not self._should_retry():
            return False
        
        payload = self._build_payload(event)
        headers = self._build_headers(payload)
        
        for attempt in range(self.max_retries):
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.post(
                        self.url,
                        json=payload if self.format == "json" else None,
                        data=payload if self.format != "json" else None,
                        headers=headers,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ) as resp:
                        if 200 <= resp.status < 300:
                            self._record_request()
                            self._record_success()
                            return True
                        else:
                            self._record_failure()
            except Exception:
                self._record_failure()
            
            if attempt < self.max_retries - 1:
                await asyncio.sleep(self.retry_backoff ** attempt)
        
        return False
    
    async def test_connection(self) -> bool:
        if not self.url:
            return False
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(self.url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                    return resp.status < 500
        except Exception:
            return False
    
    def _build_payload(self, event: SecurityEvent) -> Any:
        if self.custom_transform:
            return self.custom_transform(event)
        
        if self.format == "cef":
            return event.to_cef()
        elif self.format == "leef":
            return event.to_leef()
        return event.to_dict()
    
    def _build_headers(self, payload: Any) -> Dict[str, str]:
        headers = {"Content-Type": "application/json", **self.headers}
        
        if self.secret and isinstance(payload, dict):
            payload_bytes = json.dumps(payload, sort_keys=True).encode()
            signature = hmac.new(
                self.secret.encode(), payload_bytes, hashlib.sha256
            ).hexdigest()
            headers["X-SessionLock-Signature"] = f"sha256={signature}"
            headers["X-SessionLock-Timestamp"] = str(int(time.time()))
        
        return headers


class SplunkIntegration(IntegrationBase):
    """Splunk HTTP Event Collector (HEC) integration."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.hec_url = config.get("hec_url")
        self.token = config.get("token")
        self.index = config.get("index", "sessionlock")
        self.sourcetype = config.get("sourcetype", "_json")
        self.host = config.get("host", "sessionlock")
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.hec_url or not self.token:
            return False
        
        payload = {
            "time": event.timestamp,
            "host": self.host,
            "index": self.index,
            "sourcetype": self.sourcetype,
            "event": event.to_dict(),
        }
        
        headers = {"Authorization": f"Splunk {self.token}"}
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.hec_url,
                    json=payload,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        if not self.hec_url or not self.token:
            return False
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.hec_url,
                    json={"event": "test"},
                    headers={"Authorization": f"Splunk {self.token}"},
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as resp:
                    return resp.status < 500
        except Exception:
            return False


class ElasticIntegration(IntegrationBase):
    """Elasticsearch/OpenSearch integration."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.url = config.get("url")
        self.api_key = config.get("api_key")
        self.username = config.get("username")
        self.password = config.get("password")
        self.index_prefix = config.get("index_prefix", "sessionlock")
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.url:
            return False
        
        index = f"{self.index_prefix}-{datetime.fromtimestamp(event.timestamp).strftime('%Y.%m.%d')}"
        url = urljoin(self.url, f"{index}/_doc/{event.event_id}")
        
        auth = None
        if self.api_key:
            auth = aiohttp.BasicAuth("", self.api_key)
        elif self.username and self.password:
            auth = aiohttp.BasicAuth(self.username, self.password)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.put(
                    url,
                    json=event.to_dict(),
                    auth=auth,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        if not self.url:
            return False
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    urljoin(self.url, "_cluster/health"),
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as resp:
                    return resp.status < 500
        except Exception:
            return False


class PagerDutyIntegration(IntegrationBase):
    """PagerDuty Events API v2 integration."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.routing_key = config.get("routing_key")
        self.url = "https://events.pagerduty.com/v2/enqueue"
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.routing_key:
            return False
        
        # Only send high/critical severity
        if event.severity not in (EventSeverity.HIGH, EventSeverity.CRITICAL):
            return True
        
        payload = {
            "routing_key": self.routing_key,
            "event_action": "trigger",
            "dedup_key": f"sessionlock-{event.organization_id}-{event.user_id}-{event.category.value}",
            "payload": {
                "summary": f"SessionLock: {event.category.name} for user {event.user_id}",
                "severity": event.severity.value,
                "source": "SessionLock",
                "component": event.organization_id,
                "group": "Security",
                "class": event.category.value,
                "custom_details": event.to_dict(),
            },
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        return bool(self.routing_key)


class SlackIntegration(IntegrationBase):
    """Slack webhook integration with rich formatting."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.webhook_url = config.get("webhook_url")
        self.channel = config.get("channel")
        self.username = config.get("username", "SessionLock")
        self.icon_emoji = config.get("icon_emoji", ":shield:")
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.webhook_url:
            return False
        
        # Color by severity
        color_map = {
            EventSeverity.INFO: "#36a64f",
            EventSeverity.LOW: "#36a64f",
            EventSeverity.MEDIUM: "#ff9900",
            EventSeverity.HIGH: "#ff0000",
            EventSeverity.CRITICAL: "#8b0000",
        }
        
        payload = {
            "channel": self.channel,
            "username": self.username,
            "icon_emoji": self.icon_emoji,
            "attachments": [{
                "color": color_map.get(event.severity, "#36a64f"),
                "title": f"SessionLock Alert: {event.category.name}",
                "fields": [
                    {"title": "Organization", "value": event.organization_id, "short": True},
                    {"title": "User", "value": event.user_id, "short": True},
                    {"title": "Severity", "value": event.severity.value.upper(), "short": True},
                    {"title": "Risk Score", "value": f"{event.risk_score:.2f}", "short": True},
                    {"title": "Decision", "value": event.decision or "N/A", "short": True},
                    {"title": "IP", "value": event.ip_address or "Unknown", "short": True},
                    {"title": "Country", "value": event.country or "Unknown", "short": True},
                    {"title": "ASN", "value": event.asn or "Unknown", "short": True},
                ],
                "footer": "SessionLock ContextLatch",
                "ts": int(event.timestamp),
            }],
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        if not self.webhook_url:
            return False
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json={"text": "SessionLock integration test"},
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False


class TeamsIntegration(IntegrationBase):
    """Microsoft Teams webhook integration."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.webhook_url = config.get("webhook_url")
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not self.webhook_url:
            return False
        
        color_map = {
            EventSeverity.INFO: "0078D4",
            EventSeverity.LOW: "107C10",
            EventSeverity.MEDIUM: "FFB900",
            EventSeverity.HIGH: "D13438",
            EventSeverity.CRITICAL: "8B0000",
        }
        
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color_map.get(event.severity, "0078D4"),
            "summary": f"SessionLock: {event.category.name}",
            "sections": [{
                "activityTitle": "SessionLock Security Alert",
                "activitySubtitle": f"{event.category.name} - {event.severity.value.upper()}",
                "facts": [
                    {"name": "Organization", "value": event.organization_id},
                    {"name": "User", "value": event.user_id},
                    {"name": "Session ID", "value": event.session_id or "N/A"},
                    {"name": "Risk Score", "value": f"{event.risk_score:.2f}"},
                    {"name": "Decision", "value": event.decision or "N/A"},
                    {"name": "IP Address", "value": event.ip_address or "Unknown"},
                    {"name": "Country", "value": event.country or "Unknown"},
                    {"name": "ASN", "value": event.asn or "Unknown"},
                    {"name": "Timestamp", "value": datetime.fromtimestamp(event.timestamp).isoformat()},
                ],
                "markdown": True,
            }],
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        return bool(self.webhook_url)


class JiraIntegration(IntegrationBase):
    """Jira Cloud REST API integration for ticket creation."""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        super().__init__(name, config)
        self.base_url = config.get("base_url")
        self.email = config.get("email")
        self.api_token = config.get("api_token")
        self.project_key = config.get("project_key")
        self.issue_type = config.get("issue_type", "Task")
    
    async def send_event(self, event: SecurityEvent) -> bool:
        if not self.enabled or not all([self.base_url, self.email, self.api_token, self.project_key]):
            return False
        
        # Only create tickets for high/critical
        if event.severity not in (EventSeverity.HIGH, EventSeverity.CRITICAL):
            return True
        
        summary = f"[SessionLock] {event.category.name} - {event.user_id} ({event.organization_id})"
        description = self._build_description(event)
        
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": self.issue_type},
                "labels": ["sessionlock", "security", event.category.value, event.severity.value],
            }
        }
        
        auth = aiohttp.BasicAuth(self.email, self.api_token)
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    urljoin(self.base_url, "rest/api/3/issue"),
                    json=payload,
                    auth=auth,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    return 200 <= resp.status < 300
        except Exception:
            return False
    
    async def test_connection(self) -> bool:
        if not all([self.base_url, self.email, self.api_token]):
            return False
        auth = aiohttp.BasicAuth(self.email, self.api_token)
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    urljoin(self.base_url, "rest/api/3/myself"),
                    auth=auth,
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as resp:
                    return resp.status == 200
        except Exception:
            return False
    
    def _build_description(self, event: SecurityEvent) -> Dict:
        return {
            "type": "doc",
            "version": 1,
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "SessionLock Security Alert"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Category: {event.category.name}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Severity: {event.severity.value.upper()}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Organization: {event.organization_id}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"User: {event.user_id}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Session ID: {event.session_id or 'N/A'}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Risk Score: {event.risk_score:.2f}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Decision: {event.decision or 'N/A'}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"IP: {event.ip_address or 'Unknown'}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Country: {event.country or 'Unknown'}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"ASN: {event.asn or 'Unknown'}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Timestamp: {datetime.fromtimestamp(event.timestamp).isoformat()}"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": f"Details: {json.dumps(event.details, indent=2)}"}]},
            ],
        }


class IntegrationManager:
    """Manages all integrations and routes events."""
    
    def __init__(self):
        self.integrations: Dict[str, IntegrationBase] = {}
        self.event_queue: asyncio.Queue = asyncio.Queue()
        self._running = False
        self._worker_task: Optional[asyncio.Task] = None
        self.filters: Dict[str, List[EventCategory]] = {}  # integration -> allowed categories
        self.severity_filters: Dict[str, List[EventSeverity]] = {}
    
    def add_integration(
        self,
        name: str,
        integration: IntegrationBase,
        categories: Optional[List[EventCategory]] = None,
        severities: Optional[List[EventSeverity]] = None,
    ):
        """Register an integration with optional filters."""
        self.integrations[name] = integration
        if categories:
            self.filters[name] = categories
        if severities:
            self.severity_filters[name] = severities
    
    def remove_integration(self, name: str):
        """Remove an integration."""
        self.integrations.pop(name, None)
        self.filters.pop(name, None)
        self.severity_filters.pop(name, None)
    
    async def start(self):
        """Start event processing worker."""
        if self._running:
            return
        self._running = True
        self._worker_task = asyncio.create_task(self._process_events())
    
    async def stop(self):
        """Stop event processing worker."""
        self._running = False
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
    
    async def emit(self, event: SecurityEvent):
        """Emit event to queue for async processing."""
        await self.event_queue.put(event)
    
    async def emit_sync(self, event: SecurityEvent) -> Dict[str, bool]:
        """Emit event and wait for all integrations."""
        results = {}
        for name, integration in self.integrations.items():
            if self._should_send(name, event):
                results[name] = await integration.send_event(event)
            else:
                results[name] = True  # Filtered out = success
        return results
    
    def _should_send(self, integration_name: str, event: SecurityEvent) -> bool:
        if integration_name in self.filters:
            if event.category not in self.filters[integration_name]:
                return False
        if integration_name in self.severity_filters:
            if event.severity not in self.severity_filters[integration_name]:
                return False
        return True
    
    async def _process_events(self):
        while self._running:
            try:
                event = await asyncio.wait_for(self.event_queue.get(), timeout=1.0)
                await self._dispatch_event(event)
            except asyncio.TimeoutError:
                continue
            except Exception:
                pass
    
    async def _dispatch_event(self, event: SecurityEvent):
        tasks = []
        for name, integration in self.integrations.items():
            if self._should_send(name, event):
                tasks.append(integration.send_event(event))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
    
    async def test_all(self) -> Dict[str, bool]:
        """Test all integrations."""
        results = {}
        for name, integration in self.integrations.items():
            results[name] = await integration.test_connection()
        return results


def create_integration_manager(config: Dict[str, Any]) -> IntegrationManager:
    """Factory function to create IntegrationManager from config."""
    manager = IntegrationManager()
    
    integration_classes = {
        "webhook": WebhookIntegration,
        "splunk": SplunkIntegration,
        "elastic": ElasticIntegration,
        "pagerduty": PagerDutyIntegration,
        "slack": SlackIntegration,
        "teams": TeamsIntegration,
        "jira": JiraIntegration,
    }
    
    for name, int_config in config.get("integrations", {}).items():
        int_type = int_config.get("type", "webhook")
        cls = integration_classes.get(int_type)
        if not cls:
            continue
        
        integration = cls(name, int_config)
        categories = [EventCategory(c) for c in int_config.get("categories", [])]
        severities = [EventSeverity(s) for s in int_config.get("severities", [])]
        
        manager.add_integration(name, integration, categories or None, severities or None)
    
    return manager
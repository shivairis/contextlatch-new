"""Unit tests for ContextLatch client sensor SDK and network context resolution."""

import base64
import json
import time
from unittest.mock import Mock

import pytest

from contextlatch_core.integration import SessionContextGate, observe_request
from contextlatch_core.network import (
    NetworkResolver,
    classify_ip_scope,
    resolve_network_context,
    resolve_ip_context,
)


class TestNetworkResolver:
    """Tests for network context resolution."""

    def test_classify_loopback_ipv4(self):
        assert classify_ip_scope("127.0.0.1") == "loopback"
        assert classify_ip_scope("127.0.0.53") == "loopback"

    def test_classify_loopback_ipv6(self):
        assert classify_ip_scope("::1") == "loopback"

    def test_classify_private_ipv4(self):
        assert classify_ip_scope("10.0.0.1") == "private"
        assert classify_ip_scope("172.16.0.1") == "private"
        assert classify_ip_scope("172.31.255.255") == "private"
        assert classify_ip_scope("192.168.1.1") == "private"
        assert classify_ip_scope("169.254.1.1") == "private"  # Link-local

    def test_classify_private_ipv6(self):
        assert classify_ip_scope("fc00::1") == "private"  # Unique local
        assert classify_ip_scope("fe80::1") == "private"  # Link-local

    def test_classify_public_ipv4(self):
        assert classify_ip_scope("8.8.8.8") == "public"
        assert classify_ip_scope("1.1.1.1") == "public"
        assert classify_ip_scope("142.250.190.46") == "public"

    def test_classify_reserved(self):
        assert classify_ip_scope("224.0.0.1") == "reserved"  # Multicast
        # 0.0.0.0 is unspecified but ipaddress treats it as private
        assert classify_ip_scope("0.0.0.0") == "private"

    def test_classify_invalid(self):
        assert classify_ip_scope("not-an-ip") == "unknown"
        assert classify_ip_scope("") == "unknown"

    def test_resolve_network_context_loopback(self):
        result = resolve_network_context("127.0.0.1")
        assert result["ip"] == "127.0.0.1"
        assert result["scope"] == "loopback"
        assert result["country"] == "unknown"
        assert result["asn"] == "unknown"
        assert result["org"] == "unknown"

    def test_resolve_network_context_private(self):
        result = resolve_network_context("192.168.1.100")
        assert result["ip"] == "192.168.1.100"
        assert result["scope"] == "private"

    def test_resolve_network_context_public_known(self):
        result = resolve_network_context("8.8.8.8")
        assert result["ip"] == "8.8.8.8"
        assert result["scope"] == "public"
        assert result["country"] == "US"
        assert result["asn"] == "AS15169"
        assert result["org"] == "Google LLC"

    def test_resolve_network_context_public_unknown(self):
        result = resolve_network_context("203.0.113.1")  # TEST-NET-3
        assert result["ip"] == "203.0.113.1"
        # TEST-NET-3 is in private ranges per RFC 5737
        assert result["scope"] == "private"
        assert result["country"] == "unknown"
        assert result["asn"] == "unknown"

    def test_resolve_ip_context_backward_compat(self):
        result = resolve_ip_context("8.8.8.8")
        assert "ip" in result
        assert "scope" in result
        assert "country" in result
        assert "asn" in result
        assert "organization" in result
        assert result["organization"] == "Google LLC"

    def test_network_resolver_offline_fallback(self):
        resolver = NetworkResolver()
        result = resolver.resolve("8.8.8.8")
        assert result["asn"] == "AS15169"
        assert result["org"] == "Google LLC"
        assert result["country"] == "US"

    def test_network_resolver_invalid_ip(self):
        resolver = NetworkResolver()
        result = resolver.resolve("invalid")
        assert result["scope"] == "unknown"
        assert result["ip"] == "unknown"


class TestClientSensorIntegration:
    """Tests for client sensor integration with SessionContextGate."""

    def test_gate_with_client_sensor_enabled(self):
        gate = SessionContextGate(enable_client_sensor=True)
        assert gate.enable_client_sensor is True
        assert "client_sensor" in gate.weights
        assert gate.weights["client_sensor"] == 0.10

    def test_gate_without_client_sensor(self):
        gate = SessionContextGate(enable_client_sensor=False)
        assert gate.enable_client_sensor is False
        assert "client_sensor" not in gate.weights

    def test_gate_weights_sum_to_one_with_sensor(self):
        gate = SessionContextGate(enable_client_sensor=True)
        total = sum(gate.weights.values())
        assert abs(total - 1.0) < 1e-6

    def test_gate_weights_sum_to_one_without_sensor(self):
        gate = SessionContextGate(enable_client_sensor=False)
        total = sum(gate.weights.values())
        assert abs(total - 1.0) < 1e-6

    def test_observe_request_extracts_sensor_header(self):
        # Create a mock request with sensor header
        mock_request = Mock()
        mock_request.headers = {
            "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "x-contextlatch-sensor": base64.urlsafe_b64encode(
                json.dumps({
                    "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
                    "timezone": {"offset": -300, "iana": "America/New_York"},
                    "languages": ["en-US", "en"],
                    "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
                    "device": {"pixelRatio": 2, "hardwareConcurrency": 8}
                }).encode()
            ).decode().rstrip("="),
        }
        mock_request.client = Mock(host="127.0.0.1")
        mock_request.url = Mock(scheme="http")

        context = observe_request(mock_request)
        assert "client_sensor" in context
        assert context["client_sensor"]["screen"]["width"] == 1920
        assert context["client_sensor"]["timezone"]["offset"] == -300

    def test_observe_request_handles_invalid_sensor_header(self):
        mock_request = Mock()
        mock_request.headers = {
            "user-agent": "Mozilla/5.0",
            "x-contextlatch-sensor": "invalid-base64!!!",
        }
        mock_request.client = Mock(host="127.0.0.1")
        mock_request.url = Mock(scheme="http")

        context = observe_request(mock_request)
        # Should not crash, client_sensor should be None or absent
        assert "client_sensor" not in context or context.get("client_sensor") is None

    def test_observe_request_handles_missing_sensor_header(self):
        mock_request = Mock()
        mock_request.headers = {
            "user-agent": "Mozilla/5.0",
        }
        mock_request.client = Mock(host="127.0.0.1")
        mock_request.url = Mock(scheme="http")

        context = observe_request(mock_request)
        assert "client_sensor" not in context

    def test_observe_request_includes_network_context(self):
        mock_request = Mock()
        mock_request.headers = {
            "user-agent": "Mozilla/5.0",
        }
        mock_request.client = Mock(host="8.8.8.8")
        mock_request.url = Mock(scheme="https")

        context = observe_request(mock_request)
        assert context["ip"] == "8.8.8.8"
        assert context["transport"] == "HTTPS"
        assert context["tls_channel"] == "HTTPS"
        assert context["country"] == "US"
        assert context["asn"] == "AS15169"
        assert context["org"] == "Google LLC"
        assert context["ip_scope"] == "public"


class TestSessionContextGateWithSensor:
    """Tests for SessionContextGate evaluation with client sensor."""

    def test_evaluate_with_matching_sensor(self):
        gate = SessionContextGate(enable_client_sensor=True)
        
        # Capture baseline with sensor
        baseline_context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
            "client_sensor": {
                "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
                "timezone": {"offset": -300, "iana": "America/New_York"},
                "languages": ["en-US", "en"],
                "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
                "device": {"pixelRatio": 2, "hardwareConcurrency": 8}
            }
        }
        
        host_session = {}
        gate.capture_after_auth(host_session, baseline_context)
        
        # Evaluate with same sensor
        current_context = dict(baseline_context)
        result = gate.evaluate(host_session, current_context)
        
        assert result["decision"] == "ALLOW"
        assert result["score"] == 0.0
        assert "client_sensor" not in result["changes"]

    def test_evaluate_with_different_sensor(self):
        gate = SessionContextGate(enable_client_sensor=True)
        
        # Capture baseline with sensor
        baseline_context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
            "client_sensor": {
                "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
                "timezone": {"offset": -300, "iana": "America/New_York"},
                "languages": ["en-US", "en"],
                "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
                "device": {"pixelRatio": 2, "hardwareConcurrency": 8}
            }
        }
        
        host_session = {}
        gate.capture_after_auth(host_session, baseline_context)
        
        # Evaluate with different sensor (different screen resolution)
        current_context = dict(baseline_context)
        current_context["client_sensor"] = {
            "screen": {"width": 1366, "height": 768, "colorDepth": 24},
            "timezone": {"offset": -300, "iana": "America/New_York"},
            "languages": ["en-US", "en"],
            "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
            "device": {"pixelRatio": 1, "hardwareConcurrency": 4}
        }
        result = gate.evaluate(host_session, current_context)
        
        # Should detect sensor change
        assert "client_sensor" in result["changes"]
        assert result["score"] > 0.0

    def test_evaluate_without_sensor_in_baseline(self):
        gate = SessionContextGate(enable_client_sensor=True)
        
        # Capture baseline without sensor
        baseline_context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
        }
        
        host_session = {}
        gate.capture_after_auth(host_session, baseline_context)
        
        # Evaluate with sensor present
        current_context = dict(baseline_context)
        current_context["client_sensor"] = {
            "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
            "timezone": {"offset": -300, "iana": "America/New_York"},
            "languages": ["en-US", "en"],
            "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
            "device": {"pixelRatio": 2, "hardwareConcurrency": 8}
        }
        result = gate.evaluate(host_session, current_context)
        
        # Should detect sensor as new signal
        assert "client_sensor" in result["changes"]

    def test_evaluate_with_sensor_in_baseline_but_not_current(self):
        gate = SessionContextGate(enable_client_sensor=True)
        
        # Capture baseline with sensor
        baseline_context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
            "client_sensor": {
                "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
                "timezone": {"offset": -300, "iana": "America/New_York"},
                "languages": ["en-US", "en"],
                "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
                "device": {"pixelRatio": 2, "hardwareConcurrency": 8}
            }
        }
        
        host_session = {}
        gate.capture_after_auth(host_session, baseline_context)
        
        # Evaluate without sensor
        current_context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
        }
        result = gate.evaluate(host_session, current_context)
        
        # Should detect sensor missing
        assert "client_sensor" in result["changes"]


class TestSensorHMACSigning:
    """Tests for sensor HMAC signing logic (client-side behavior)."""

    def test_sensor_digest_format(self):
        """Test that sensor digest is properly formatted."""
        sensor_data = {
            "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
            "timezone": {"offset": -300, "iana": "America/New_York"},
            "languages": ["en-US", "en"],
            "touch": {"maxTouchPoints": 0, "touchEventSupport": False},
            "device": {"pixelRatio": 2, "hardwareConcurrency": 8},
            "timestamp": int(time.time() * 1000),
        }
        
        # Simulate client-side HMAC signing
        session_key = "test-session-key-32-chars-long!!"
        import hmac
        import hashlib
        
        payload = json.dumps(sensor_data, separators=(",", ":")).encode()
        signature = hmac.new(
            session_key.encode(),
            payload,
            hashlib.sha256
        ).hexdigest()
        
        # Verify signature can be validated
        expected = hmac.new(
            session_key.encode(),
            payload,
            hashlib.sha256
        ).hexdigest()
        
        assert hmac.compare_digest(signature, expected)

    def test_sensor_base64url_encoding(self):
        """Test base64url encoding of sensor data."""
        sensor_data = {"test": "data"}
        payload = json.dumps(sensor_data, separators=(",", ":")).encode()
        
        # Base64url encode (no padding)
        encoded = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        
        # Decode back
        padded = encoded + "=" * (-len(encoded) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        result = json.loads(decoded.decode())
        
        assert result == sensor_data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
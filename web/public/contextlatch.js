/**
 * ContextLatch Client-Side Sensor SDK
 * Lightweight browser environment fingerprinting for session integrity
 * Version: 1.0.0
 * Size target: < 5KB gzipped
 */

(function(global) {
  'use strict';

  // Configuration
  const CONFIG = {
    headerName: 'X-ContextLatch-Sensor',
    registerEndpoint: '/api/sensor/register',
    timeout: 5000,
    retries: 2
  };

  // Utility functions
  const utils = {
    // Generate a stable hash from string
    hash: function(str) {
      let hash = 0;
      for (let i = 0; i < str.length; i++) {
        const char = str.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash; // Convert to 32bit integer
      }
      return Math.abs(hash).toString(36);
    },

    // Simple HMAC-SHA256 using Web Crypto API
    hmac: async function(key, data) {
      const encoder = new TextEncoder();
      const keyData = encoder.encode(key);
      const messageData = encoder.encode(data);
      
      const cryptoKey = await crypto.subtle.importKey(
        'raw',
        keyData,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      
      const signature = await crypto.subtle.sign('HMAC', cryptoKey, messageData);
      return Array.from(new Uint8Array(signature))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
    },

    // Base64 URL-safe encoding
    base64url: function(bytes) {
      return btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    }
  };

  // Sensor data collection
  const Sensor = {
    // Collect all client environment signals
    collect: function() {
      const screen = global.screen || {};
      const navigator = global.navigator || {};
      const window = global.window || {};

      return {
        // Screen properties
        screen: {
          width: screen.width || 0,
          height: screen.height || 0,
          colorDepth: screen.colorDepth || 0,
          pixelDepth: screen.pixelDepth || 0,
          availWidth: screen.availWidth || 0,
          availHeight: screen.availHeight || 0
        },

        // Timezone
        timezone: {
          offset: new Date().getTimezoneOffset(),
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'unknown'
        },

        // Language preferences
        languages: {
          language: navigator.language || 'unknown',
          languages: navigator.languages ? Array.from(navigator.languages) : []
        },

        // Touch capability
        touch: {
          maxTouchPoints: navigator.maxTouchPoints || 0,
          touchEnabled: 'ontouchstart' in window || navigator.maxTouchPoints > 0
        },

        // Device memory (if available)
        deviceMemory: navigator.deviceMemory || null,

        // Hardware concurrency
        hardwareConcurrency: navigator.hardwareConcurrency || null,

        // Platform info
        platform: navigator.platform || 'unknown',

        // Cookie enabled
        cookieEnabled: navigator.cookieEnabled !== false,

        // Do Not Track
        doNotTrack: navigator.doNotTrack || window.doNotTrack || 'unspecified',

        // Timestamp
        timestamp: Date.now()
      };
    },

    // Create a normalized fingerprint string for HMAC
    fingerprint: function(data) {
      const parts = [
        data.screen.width,
        data.screen.height,
        data.screen.colorDepth,
        data.timezone.offset,
        data.timezone.timezone,
        data.languages.language,
        data.languages.languages.join(','),
        data.touch.maxTouchPoints,
        data.touch.touchEnabled,
        data.deviceMemory,
        data.hardwareConcurrency,
        data.platform,
        data.cookieEnabled,
        data.doNotTrack
      ];
      return parts.join('|');
    }
  };

  // Main ContextLatch Sensor class
  class ContextLatchSensor {
    constructor(options = {}) {
      this.config = { ...CONFIG, ...options };
      this.sessionKey = null;
      this.initialized = false;
      this.listeners = new Set();
    }

    // Initialize with session key from backend
    async init(sessionKey) {
      this.sessionKey = sessionKey;
      this.initialized = true;
      this._attachRequestInterceptor();
      return this;
    }

    // Collect and return sensor data
    async collect() {
      const data = Sensor.collect();
      data.fingerprint = Sensor.fingerprint(data);
      
      if (this.sessionKey) {
        data.hmac = await utils.hmac(this.sessionKey, data.fingerprint);
      }
      
      return data;
    }

    // Get sensor header value
    async getHeaderValue() {
      const data = await this.collect();
      return this.config.base64url 
        ? utils.base64url(new TextEncoder().encode(JSON.stringify(data)))
        : JSON.stringify(data);
    }

    // Attach to fetch/XHR to automatically add sensor header
    _attachRequestInterceptor() {
      const self = this;
      const originalFetch = global.fetch;
      
      global.fetch = async function(url, options = {}) {
        // Only add sensor to same-origin API requests
        if (self._shouldAddSensor(url)) {
          const sensorHeader = await self.getHeaderValue();
          options.headers = {
            ...options.headers,
            [self.config.headerName]: sensorHeader
          };
        }
        return originalFetch.apply(this, [url, options]);
      };

      // Also intercept XHR
      const originalXHROpen = XMLHttpRequest.prototype.open;
      const originalXHRSend = XMLHttpRequest.prototype.send;
      
      XMLHttpRequest.prototype.open = function(method, url) {
        this._clUrl = url;
        this._clMethod = method;
        return originalXHROpen.apply(this, arguments);
      };
      
      XMLHttpRequest.prototype.send = async function(body) {
        if (self._shouldAddSensor(this._clUrl)) {
          const sensorHeader = await self.getHeaderValue();
          this.setRequestHeader(self.config.headerName, sensorHeader);
        }
        return originalXHRSend.apply(this, [body]);
      };
    }

    // Determine if sensor should be added to request
    _shouldAddSensor(url) {
      if (!url) return false;
      
      try {
        const requestUrl = new URL(url, global.location.origin);
        const currentOrigin = global.location.origin;
        
        // Only add to same-origin API requests
        return requestUrl.origin === currentOrigin && 
               requestUrl.pathname.startsWith('/api/');
      } catch (e) {
        return false;
      }
    }

    // Register callback for sensor updates
    onUpdate(callback) {
      this.listeners.add(callback);
      return () => this.listeners.delete(callback);
    }

    // Notify listeners of sensor data change
    _notify(data) {
      this.listeners.forEach(cb => cb(data));
    }
  }

  // Auto-initialize if session key is available in meta tag
  function autoInit() {
    const metaKey = document.querySelector('meta[name="contextlatch-session-key"]');
    if (metaKey && metaKey.content) {
      const sensor = new ContextLatchSensor();
      sensor.init(metaKey.content).then(s => {
        global.ContextLatch = s;
        // Dispatch ready event
        document.dispatchEvent(new CustomEvent('contextlatch:ready', { detail: s }));
      });
    }
  }

  // Export
  global.ContextLatchSensor = ContextLatchSensor;
  global.ContextLatch = null; // Will be set after init

  // Auto-init on DOM ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoInit);
  } else {
    autoInit();
  }

})(typeof window !== 'undefined' ? window : self);

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { ContextLatchSensor };
}
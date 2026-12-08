/**
 * WaSender Alert Monitor Service
 * Watches WaSender session health via both periodic polling and real-time webhook events.
 * Sends alerts via AlertingService (https://alert.matrixupp.com/alert/send/group) on disconnects,
 * auth failures, QR expiration/logout, or API reachability errors, with cooldown & recovery alerts.
 */

const axios = require('axios');
const AlertingService = require('./alertingService');
const { getServiceLogger } = require('./loggingService');

const DOWN_STATUSES = new Set([
  'disconnected',
  'logged_out',
  'need_scan',
  'qr',
  'error',
  'not_found',
  'close'
]);

class WasenderAlertMonitor {
  constructor(options = {}) {
    this.logger = getServiceLogger('wasender-alert-monitor');
    this.alertingService = options.alertingService || new AlertingService({
      enabled: process.env.ALERTS_ENABLED !== 'false',
      channels: ['console', 'log', 'webhook'],
      webhookUrl: process.env.ALERT_WEBHOOK_URL || 'https://alert.matrixupp.com/alert/send/group',
      alertServiceName: process.env.ALERT_SERVICE_NAME || 'matrix'
    });

    this.sessionName = process.env.WASENDER_SESSION_NAME || 'matrixSession';
    this.baseURL = process.env.WASENDER_BASE_URL || 'https://wasenderapi.com';
    this.pollIntervalMs = parseInt(process.env.WASENDER_MONITOR_INTERVAL_MS, 10) || 60000;
    this.cooldownMs = parseInt(process.env.ALERT_COOLDOWN_MS, 10) || 300000;
    this.failureThreshold = parseInt(process.env.WASENDER_FAILURE_THRESHOLD, 10) || 2;

    this.timer = null;
    this.isRunning = false;
    this.inAlertState = false;
    this.consecutiveFailures = 0;
    this.lastStatus = 'unknown';
    this.lastCheckAt = null;
    this.lastError = null;
    this.lastAlertAt = 0;
    this.lastAlertReason = null;
    this.io = options.io || null;
  }

  setSocketServer(io) {
    this.io = io;
  }

  isLocalOfflineMode() {
    if (process.env.WASENDER_LOCAL_MODE === 'true') return true;
    const token = (process.env.WASENDER_PERSONAL_ACCESS_TOKEN || '').trim();
    const apiKey = (process.env.WASENDER_API_KEY || '').trim();
    const isPlaceholder = (val) => !val || /^(your_|change_this|placeholder)/i.test(val);
    return isPlaceholder(token) || isPlaceholder(apiKey);
  }

  /**
   * Start periodic WaSender health monitoring
   */
  start() {
    if (this.isRunning) return;
    if (process.env.ALERTS_ENABLED === 'false') {
      this.logger.info('WaSender alert monitor disabled (ALERTS_ENABLED=false)');
      return;
    }

    this.isRunning = true;
    this.logger.info('Starting WaSender Alert Monitor', {
      sessionName: this.sessionName,
      pollIntervalMs: this.pollIntervalMs,
      cooldownMs: this.cooldownMs,
      webhookUrl: this.alertingService.config.webhookUrl
    });

    // Run an initial check after startup settles, then poll periodically
    setTimeout(() => {
      if (this.isRunning) {
        this.checkSessionHealth().catch((err) => {
          this.logger.error('Initial WaSender health check error', { error: err.message });
        });
      }
    }, 8000);

    this.timer = setInterval(() => {
      this.checkSessionHealth().catch((err) => {
        this.logger.error('Periodic WaSender health check error', { error: err.message });
      });
    }, this.pollIntervalMs);
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.isRunning = false;
    this.logger.info('WaSender Alert Monitor stopped');
  }

  /**
   * Poll WaSender API for the configured session status
   */
  async checkSessionHealth() {
    this.lastCheckAt = new Date().toISOString();

    if (this.isLocalOfflineMode()) {
      this.lastStatus = 'local_mode';
      this.lastError = null;
      return { status: 'local_mode', skipped: true };
    }

    try {
      const token = process.env.WASENDER_PERSONAL_ACCESS_TOKEN;
      const response = await axios.get(`${this.baseURL}/api/whatsapp-sessions`, {
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        timeout: 15000
      });

      const sessions = response.data?.data;
      if (!response.data?.success || !Array.isArray(sessions)) {
        throw new Error('Unexpected response from WaSender /api/whatsapp-sessions');
      }

      const session = sessions.find((s) => s.name === this.sessionName);
      if (!session) {
        this.lastStatus = 'not_found';
        this.consecutiveFailures++;
        this.lastError = `Session "${this.sessionName}" not found in WaSender`;
        await this.maybeTriggerFailureAlert(
          'session_not_found',
          'high',
          `[WhatsApp / WaSender] Session "${this.sessionName}" was not found on WaSender API.`
        );
        return { status: 'not_found' };
      }

      this.lastStatus = session.status || 'unknown';

      if (session.status === 'connected') {
        this.consecutiveFailures = 0;
        this.lastError = null;
        if (this.inAlertState) {
          await this.sendRecoveryAlert(
            `[WhatsApp / WaSender] Session "${this.sessionName}" recovered and is now CONNECTED.`
          );
        }
        return { status: 'connected', session };
      }

      // Non-connected status
      this.consecutiveFailures++;
      this.lastError = `Session status is "${session.status}"`;
      const priority = session.status === 'logged_out' || session.status === 'error' ? 'critical' : 'high';
      await this.maybeTriggerFailureAlert(
        `session_${session.status}`,
        priority,
        `[WhatsApp / WaSender] Session "${this.sessionName}" is NOT connected (status: ${session.status}). Immediate attention or QR re-scan may be required.`
      );
      return { status: session.status, session };
    } catch (error) {
      this.consecutiveFailures++;
      this.lastStatus = 'api_error';
      const statusCode = error.response?.status;
      const detail = error.response?.data?.message || error.message;
      this.lastError = statusCode ? `HTTP ${statusCode}: ${detail}` : detail;

      const priority = statusCode === 401 || statusCode === 403 ? 'critical' : 'high';
      await this.maybeTriggerFailureAlert(
        'wasender_api_error',
        priority,
        `[WhatsApp / WaSender] WaSender API health check failed for "${this.sessionName}" (${this.lastError}).`
      );
      return { status: 'api_error', error: this.lastError };
    }
  }

  /**
   * Handle real-time webhook session/connection/auth events immediately
   */
  async handleWebhookEvent(eventType, eventData = {}) {
    if (process.env.ALERTS_ENABLED === 'false') return;

    this.lastCheckAt = new Date().toISOString();
    const sessionId = eventData.sessionId || this.sessionName;

    if (eventType === 'auth.failure') {
      const reason = eventData.reason || 'Authentication failure';
      this.lastStatus = 'auth_failure';
      this.lastError = reason;
      this.consecutiveFailures++;
      await this.dispatchAlert(
        'auth_failure',
        'critical',
        `[WhatsApp / WaSender] Authentication failed for session "${sessionId}": ${reason}`
      );
      this.emitUiStatus({ isAuthenticated: false, isReady: false, status: 'disconnected', message: reason });
      return;
    }

    if (eventType === 'connection.update') {
      const connection = eventData.connection;
      if (connection === 'close') {
        const disconnectReason = eventData.lastDisconnect?.error?.message || eventData.lastDisconnect?.reason || 'Connection closed';
        this.lastStatus = 'disconnected';
        this.lastError = disconnectReason;
        this.consecutiveFailures++;
        await this.dispatchAlert(
          'connection_closed',
          'critical',
          `[WhatsApp / WaSender] Session "${sessionId}" disconnected unexpectedly (${disconnectReason}).`
        );
        this.emitUiStatus({ isAuthenticated: false, isReady: false, status: 'disconnected', message: disconnectReason });
      } else if (connection === 'open') {
        this.lastStatus = 'connected';
        this.consecutiveFailures = 0;
        this.lastError = null;
        if (this.inAlertState) {
          await this.sendRecoveryAlert(`[WhatsApp / WaSender] Session "${sessionId}" reconnected and is OPEN.`);
        }
        this.emitUiStatus({ isAuthenticated: true, isReady: true, status: 'connected', sessionName: sessionId });
      }
      return;
    }

    if (eventType === 'session.status') {
      const status = String(eventData.status || '').toLowerCase();
      this.lastStatus = status || 'unknown';
      if (status === 'connected') {
        this.consecutiveFailures = 0;
        this.lastError = null;
        if (this.inAlertState) {
          await this.sendRecoveryAlert(`[WhatsApp / WaSender] Session "${sessionId}" status is now CONNECTED.`);
        }
        this.emitUiStatus({ isAuthenticated: true, isReady: true, status: 'connected', sessionName: sessionId });
      } else if (DOWN_STATUSES.has(status)) {
        const detail = eventData.message || `Status changed to ${status}`;
        this.lastError = detail;
        this.consecutiveFailures++;
        const priority = status === 'logged_out' || status === 'error' ? 'critical' : 'high';
        await this.dispatchAlert(
          `webhook_status_${status}`,
          priority,
          `[WhatsApp / WaSender] Session "${sessionId}" went down (status: ${status}${eventData.message ? ` — ${eventData.message}` : ''}).`
        );
        this.emitUiStatus({ isAuthenticated: false, isReady: false, status, message: detail });
      }
      return;
    }

    if (eventType === 'qrcode.updated') {
      this.lastStatus = 'need_scan';
      this.lastError = 'QR code authentication required';
      await this.dispatchAlert(
        'qr_required',
        'high',
        `[WhatsApp / WaSender] QR code scan required for session "${sessionId}". Please scan at /qr.`
      );
      this.emitUiStatus({ isAuthenticated: false, isReady: false, status: 'need_scan', qrCode: eventData.qrCode });
      return;
    }

    if (eventType === 'auth.success') {
      this.lastStatus = 'connected';
      this.consecutiveFailures = 0;
      this.lastError = null;
      if (this.inAlertState) {
        await this.sendRecoveryAlert(`[WhatsApp / WaSender] Session "${sessionId}" authenticated successfully.`);
      }
      this.emitUiStatus({ isAuthenticated: true, isReady: true, status: 'connected', sessionName: sessionId });
    }
  }

  async maybeTriggerFailureAlert(reasonKey, priority, message) {
    if (this.consecutiveFailures < this.failureThreshold) {
      this.logger.warn('WaSender check failed; waiting for failure threshold before alerting', {
        reasonKey,
        consecutiveFailures: this.consecutiveFailures,
        threshold: this.failureThreshold
      });
      return null;
    }
    return this.dispatchAlert(reasonKey, priority, message);
  }

  async dispatchAlert(reasonKey, priority, message) {
    const now = Date.now();
    if (this.inAlertState && this.lastAlertReason === reasonKey && (now - this.lastAlertAt) < this.cooldownMs) {
      this.logger.debug('Alert cooldown active, skipping duplicate alert', { reasonKey });
      return { sent: false, reason: 'cooldown' };
    }

    this.inAlertState = true;
    this.lastAlertAt = now;
    this.lastAlertReason = reasonKey;

    return this.alertingService.sendAlert({
      id: `wa_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      type: reasonKey,
      priority,
      severity: priority,
      service: this.alertingService.config.alertServiceName,
      serviceName: 'wasender',
      message,
      error: this.lastError,
      timestamp: new Date().toISOString()
    });
  }

  async sendRecoveryAlert(message) {
    this.inAlertState = false;
    this.lastAlertReason = null;

    return this.alertingService.sendAlert({
      id: `wa_rec_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      type: 'session_recovered',
      priority: 'low',
      severity: 'low',
      service: this.alertingService.config.alertServiceName,
      serviceName: 'wasender',
      message,
      timestamp: new Date().toISOString()
    });
  }

  /**
   * Send an immediate manual test alert to verify the AlertOps / Telegram endpoint
   */
  async sendTestAlert(customMessage = null, priority = 'high') {
    const msg = customMessage || `[WhatsApp / WaSender] Test alert from "${this.sessionName}" — Alert service is active.`;
    return this.alertingService.sendAlert({
      id: `wa_test_${Date.now()}`,
      type: 'manual_test',
      priority,
      severity: priority,
      service: this.alertingService.config.alertServiceName,
      serviceName: 'wasender',
      message: msg,
      timestamp: new Date().toISOString()
    });
  }

  emitUiStatus(statusPayload) {
    if (this.io) {
      this.io.emit('whatsapp-status-update', statusPayload);
    }
  }

  getStatus() {
    return {
      enabled: process.env.ALERTS_ENABLED !== 'false',
      isRunning: this.isRunning,
      localOfflineMode: this.isLocalOfflineMode(),
      sessionName: this.sessionName,
      lastStatus: this.lastStatus,
      inAlertState: this.inAlertState,
      consecutiveFailures: this.consecutiveFailures,
      failureThreshold: this.failureThreshold,
      lastCheckAt: this.lastCheckAt,
      lastAlertAt: this.lastAlertAt ? new Date(this.lastAlertAt).toISOString() : null,
      lastAlertReason: this.lastAlertReason,
      lastError: this.lastError,
      webhookUrl: this.alertingService.config.webhookUrl,
      alertServiceName: this.alertingService.config.alertServiceName,
      recentAlerts: this.alertingService.getAlertHistory().slice(0, 15)
    };
  }
}

module.exports = WasenderAlertMonitor;

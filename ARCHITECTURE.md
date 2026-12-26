# System Architecture — WhatsApp Message Capture Console

This document captures the verified runtime architecture of `SOCIAL_MEDIA_WHATSAPP_MODULE` based on the active source files.

## 1. High-Level Architecture & Data Flow

```mermaid
flowchart LR
  WA["WhatsApp / WaSenderAPI Cloud"] -->|"POST /webhook/wasender (messages, groups, session, QR)"| WH["WebhookHandler (src/services/wasender/webhookHandler.js)"]
  WH -->|"messages.upsert / received / group / personal"| GMM["GroupMessageMonitor (src/services/wasender/groupMessageMonitor.js)"]
  GMM -->|"shouldProcessMessage()"| MFS["MessageFilterService (443 keywords, 75 districts)"]
  GMM -->|"saveGroupMessage()"| DB["DatabaseService (MySQL / Sequelize)"]
  DB --> PB["post_bank / common_attachments / post_users"]
  GMM -->|"encrypted media"| MD["MediaDecryptionService -> ./attachments"]
  WH -->|"session.status / qrcode.updated / auth.failure"| WAM["WasenderAlertMonitor (src/services/wasenderAlertMonitor.js)"]
  WA -->|"60s GET /api/whatsapp-sessions poll"| WAM
  WAM -->|"threshold / recovery alerts"| AS["AlertingService (src/services/alertingService.js)"]
  AS -->|"POST https://alert.matrixupp.com/alert/send/group (service: matrix)"| AO["AlertOps -> Telegram"]
  WH -->|"io.emit('new-message')"| UI["Authenticated Web Console (src/server.js + src/public/)"]
```

## 2. Core Components

| Layer | File | Responsibility |
| --- | --- | --- |
| Entrypoint | `src/index.js` | Boots `DatabaseService`, `KeywordUpdateService`, `WasenderClient`, `SessionManager`, `WebhookHandler`, Express `Server`, and `WasenderAlertMonitor`. Handles graceful shutdown. |
| Web & Security | `src/server.js`, `src/security/*`, `src/routes/authRoutes.js`, `src/routes/securityAdminRoutes.js`, `src/views/admin_security.*` | Helmet headers, trusted-proxy XFF extraction, SQLite WAL security store (`data/security.sqlite`), Argon2id login + AES-256-GCM TOTP MFA + backup codes, IP/CIDR allowlist (`pending/allowed/hold/blocked`), endpoint access rules, per-user/IP/endpoint rate limiting, CSRF verification, and `/admin/security` control console. |
| Webhook Ingestion | `src/routes/webhook.js`, `src/services/wasender/webhookHandler.js` | Processes `messages.upsert`, `messages.received`, `messages-group.received`, `messages-personal.received`, `groups.upsert`, `messages.update`, `session.status`, `qrcode.updated`, `auth.failure`, and `auth.success`. Emits Socket.IO `new-message` events on DB save. |
| Capture & Filtering | `src/services/wasender/groupMessageMonitor.js`, `src/services/messageFilterService.js` | Deduplicates message IDs, accepts `@g.us` group chats and optional 1-to-1 personal chats (`CAPTURE_PERSONAL_MESSAGES=true`), normalizes flattened `messageBody` payloads, resolves `@lid` senders, and filters against `youtube_matrix_keywords.json` + `youtube_hindi_Eng_District.json` when `MESSAGE_FILTER_ENABLED !== 'false'`. |
| Persistence & Media | `src/services/databaseService.js`, `src/services/mediaRotationService.js`, `src/routes/groupRoutes.js` | Auto-migrates and queries `post_bank`, `common_attachments`, `post_users`, and `whatsapp_group_names`; merges synced groups into `getAllGroups()`; rotates/deletes media older than 90 days in `ATTACHMENT_PATH` (`./attachments`). |
| Disconnect Alerting | `src/services/wasenderAlertMonitor.js`, `src/services/alertingService.js` | Combines instant webhook disconnect/QR triggers with periodic `/api/whatsapp-sessions` polling (skips live polling when `WASENDER_LOCAL_MODE=true` or placeholder tokens are used). Dispatches `{ service: "matrix", priority, message }` to `ALERT_WEBHOOK_URL` with threshold, cooldown, recovery alerts, and detailed HTTP error propagation. |

## 3. UI Routes & Key API Endpoints

### Console Pages (Cookie-Authenticated)
- `GET /login`: Operator login console with TOTP MFA verification/enrollment and backup-code password reset (`src/public/login.html`).
- `GET /admin/security`: Administrator-only Security Control Center (`src/views/admin_security.html`, `src/views/admin_security.js` served outside `src/public/`).
- `GET /` / `/table` / `/table.html`: Searchable Message Table (`src/public/table.html`).
- `GET /dashboard.html`: Group & Personal Chat Streams with live Socket.IO updates (`src/public/dashboard.html`, `src/public/js/main.js`).
- `GET /group_page.html`: Group Directory synced from WaSender `/api/groups` (`src/public/group_page.html`, `src/routes/groupRoutes.js`).
- `GET /media_rotation.html` / `/media-rotation`: Retention statistics & cleanup console (`src/public/media_rotation.html`).
- `GET /qr`: Session health & QR pairing (`src/public/qr.html`).
- `GET /how-it-works` / `/how_it_works.html`: Live system architecture map & runtime telemetry (`src/public/how_it_works.html`).
- Sidebar **Advance Search** links externally to `https://search.matrixupp.com/`.

### Key API Endpoints
- Auth: `GET /api/auth/me`, `POST /api/auth/login`, `POST /api/auth/mfa/setup`, `POST /api/auth/mfa/enable`, `POST /api/auth/mfa/verify`, `POST /api/auth/password-reset`, `POST /api/auth/logout`
- Security Admin (`admin` + MFA + CSRF): `GET /api/admin/security/overview`, `/connected-now`, `/ips`, `/public-endpoints`, `/users`, `/api-keys`, `/endpoints`, `/rate-limits`, `/logs`, `/history` (+ mutating POST/PATCH/DELETE routes)
- Messages & Groups: `GET /api/groups`, `GET /api/messages`, `GET /api/messages/:groupId`, `GET /api/groups/database`, `GET /api/groups/fetch-from-api`
- WaSender Session: `GET /api/whatsapp/status`, `GET /api/whatsapp/qr`, `POST /api/whatsapp/refresh-qr`, `POST /api/whatsapp/force-logout`, `GET /api/wasender/session-status`, `POST /api/wasender/reconnect`, `GET /api/wasender/metrics`
- Alerts & Health: `GET /api/alerts/status`, `POST /api/alerts/test`, `GET /health`, `GET /webhook/health`, `POST /webhook/wasender`
- Media Rotation: `GET /api/media-rotation/stats`, `GET /api/media-rotation/history`, `POST /api/cleanup/trigger`

## 4. Environment Configuration Toggles

- `WASENDER_API_KEY`, `WASENDER_PERSONAL_ACCESS_TOKEN`, `WASENDER_WEBHOOK_SECRET`, `WASENDER_SESSION_NAME`, `WASENDER_LOCAL_MODE`
- `SECURITY_ENCRYPTION_KEY`, `SECURITY_DB_PATH` (`./data/security.sqlite`), `TRUSTED_PROXIES`, `SECURITY_LOG_RETENTION_DAYS` (`30`), `AUTH_SESSION_SECRET`, `COOKIE_SECURE`
- Security CLI: `npm run security:setup`, `npm run security:restore-access`, `npm run security:reset-mfa`
- `ALERTS_ENABLED`, `ALERT_WEBHOOK_URL`, `ALERT_SERVICE_NAME` (`matrix`), `WASENDER_MONITOR_INTERVAL_MS`, `ALERT_COOLDOWN_MS`, `WASENDER_FAILURE_THRESHOLD`
- `ATTACHMENT_PATH` (default `./attachments`), `KEYWORD_SYNC_ENABLED`, `MESSAGE_FILTER_ENABLED`, `CAPTURE_PERSONAL_MESSAGES`

# WhatsApp Message Capture System

A Node.js application that monitors messages from WhatsApp groups using Wasender API and stores them in a MySQL database with a real-time web interface for viewing messages.

## Features

- Monitors WhatsApp groups and optional 1-to-1 personal chats (`CAPTURE_PERSONAL_MESSAGES=true`) using WaSender API
- Webhook-based real-time message processing (`POST /webhook/wasender`) with Socket.IO live console updates
- Stores messages, senders, groups, and attachments in MySQL (`post_bank`, `common_attachments`, `post_users`, `whatsapp_group_names`)
- Enterprise web console (`table.html`, `dashboard.html`, `group_page.html`, `media_rotation.html`, `qr.html`, `how_it_works.html`) protected by signed `HttpOnly` cookie authentication (`/login`)
- WaSender disconnect & failure alerting (`WasenderAlertMonitor` + `AlertingService`) integrated with AlertOps Telegram (`service: "matrix"`) plus a UI **Test Alert** modal
- Media file decryption and 90-day retention rotation (`./attachments`)
- Configurable keyword & district filtering (`MESSAGE_FILTER_ENABLED`, `KEYWORD_SYNC_ENABLED`)

## Requirements

- Node.js (v14 or higher)
- MySQL database
- Wasender API account and credentials
- WhatsApp Business account

## Installation

1. Clone the repository

```bash
git clone <repository-url>
cd whatsapp-integration
```

2. Install dependencies

```bash
npm install
```

3. Configure environment variables

Copy the `.env.example` file to `.env` and update the values:

```bash
cp .env.example .env
```

Edit the `.env` file with your MySQL database credentials and Wasender API settings:

```env
# Required Wasender API Configuration
WASENDER_API_KEY=your_session_api_key_here
WASENDER_PERSONAL_ACCESS_TOKEN=your_account_token_here
WASENDER_WEBHOOK_SECRET=your_webhook_secret_here
WASENDER_BASE_URL=https://wasenderapi.com
WASENDER_SESSION_NAME=group_monitor_session

# Database Configuration
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=your_password
DB_NAME=whatsapp_messages
```

4. Create MySQL database

```sql
CREATE DATABASE whatsapp_messages;
```

The application will automatically create the required tables on startup.

## Usage

### Standard Mode (with Web Interface)

1. Start the application

```bash
npm start
```

For development with auto-restart:

```bash
npm run dev
```

2. Authenticate your WhatsApp session

Visit `http://localhost:3000/qr` to scan the QR code with your WhatsApp Business account. The system uses Wasender API for session management.

3. Access the web interface

Open your browser and navigate to `http://localhost:3000` (or the port you configured in the `.env` file).

### Backend-Only Mode

For running on a VM or server without frontend requirements:

```bash
npm run start:backend
```

This mode disables the web server component and runs only the WhatsApp client and database services. The QR code for authentication will be displayed in the terminal.

## Architecture

The system follows a modular architecture with the following components:

- **Wasender API Integration**: Cloud-based WhatsApp API for reliable message processing
- **Webhook Handler**: Processes incoming webhook events from Wasender API
- **Session Manager**: Manages WhatsApp session authentication and health monitoring
- **Group Message Monitor**: Filters and processes only group messages
- **Media Decryption Service**: Handles WhatsApp media file decryption and storage
- **Database Service**: Handles MySQL database operations with new data models
- **Message Processor**: Processes and validates messages before storage
- **Web Server**: Serves web interface and API endpoints
- **Real-time Updates**: Provides real-time updates to web interface using Socket.io

## Step-by-Step Implementation Guide

### 1. Project Setup

- [x] Create Node.js project with package.json
  ```bash
  npm init -y
  ```
- [x] Install required dependencies
  ```bash
  npm install express whatsapp-web.js mysql2 socket.io dotenv qrcode-terminal
  npm install --save-dev jest nodemon
  ```
- [x] Create directory structure
  ```bash
  mkdir -p src/models src/services src/routes src/public/css src/public/js
  ```
- [x] Create environment configuration (.env file)

### 2. Database Implementation

- [x] Create database schema with messages table
- [x] Implement database connection module with connection pooling
- [x] Add database connection error handling and reconnection logic
- [x] Implement database service methods for saving and retrieving messages

### 3. Wasender API Integration

- [x] Initialize Wasender API client with authentication
- [x] Implement webhook handler for processing incoming events
- [x] Add session management via Wasender API endpoints
- [x] Create group message filtering logic
- [x] Implement media decryption service for attachments

### 4. Message Processing

- [x] Implement Message model with validation methods
- [x] Create data formatting functions for WhatsApp message processing
- [x] Process and validate messages before database storage
- [x] Integrate message processor with database service
- [x] Add error handling for message storage failures

### 5. Web Server & API

- [x] Set up Express server with basic configuration
- [x] Create route to serve main dashboard page
- [x] Implement API endpoints for retrieving groups and messages
- [x] Add error handling middleware for web server

### 6. Real-time Updates

- [x] Set up Socket.io server integration with Express
- [x] Create event handlers for broadcasting new messages
- [x] Implement client-side Socket.io connection for real-time updates

### 7. Web Interface

- [x] Build HTML template for main dashboard showing all groups
- [x] Create JavaScript for fetching and displaying messages by group
- [x] Implement real-time message updates in the web interface
- [x] Add basic CSS styling for readable message display

### 8. System Startup & Error Handling

- [x] Create main application entry point that starts all services
- [x] Implement global error handlers for uncaught exceptions
- [x] Add retry logic for failed database operations
- [x] Create fallback mechanisms for WhatsApp connection issues

## API Endpoints

### Message and Group Endpoints
- `GET /api/groups`: Returns all groups from `post_bank` merged with synced `whatsapp_group_names`
- `GET /api/messages/:groupId`: Returns messages for a specific group or personal chat
- `GET /api/messages`: Returns all messages with pagination
- `GET /api/groups/database`: Lists groups saved in `whatsapp_group_names`
- `GET /api/groups/fetch-from-api`: Syncs groups from WaSender `GET /api/groups` (`jid` / `id`)

### Auth, Alerting & Live Docs Endpoints
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/alerts/status`, `POST /api/alerts/test`: Inspect WaSender disconnect monitor and trigger AlertOps Telegram tests
- `GET /how-it-works` / `/how_it_works.html`: Live system architecture & telemetry console page

### Wasender Session Endpoints
- `GET /api/wasender/session-status`: Returns current session status
- `GET /api/wasender/qr-code`: Returns QR code for authentication
- `POST /api/wasender/reconnect`: Triggers manual session reconnection
- `GET /api/wasender/groups`: Returns group information from Wasender API

### Webhook Endpoints
- `POST /webhook/wasender`: Receives webhook events from Wasender API

## Project Structure

```
├── src/
│   ├── index.js                  # Main application entry point
│   ├── server.js                 # Express server setup
│   ├── models/                   # Data models (PostBank, CommonAttachment, PostUser)
│   ├── services/
│   │   ├── databaseService.js    # MySQL database operations & auto-migration
│   │   ├── authService.js        # HMAC-SHA256 session cookies & password hashing
│   │   ├── alertingService.js    # Console, log, and AlertOps webhook delivery
│   │   ├── wasenderAlertMonitor.js # Periodic & webhook WaSender health alerting
│   │   ├── mediaRotationService.js # 90-day retention scan & cleanup
│   │   └── wasender/             # Wasender API services
│   │       ├── sessionManager.js     # Session management
│   │       ├── wasenderClient.js     # API client wrapper
│   │       ├── webhookHandler.js     # Webhook processing & Socket.IO emit
│   │       ├── groupMessageMonitor.js # Group/personal capture & normalization
│   │       ├── mediaDecryptionService.js # Media decryption
│   │       └── ngrokService.js       # Development tunnel service
│   ├── middleware/
│   │   └── authMiddleware.js     # Page & API session guards
│   ├── routes/
│   │   ├── authRoutes.js        # Login, logout, session endpoints
│   │   ├── api.js               # Console & alert API endpoints
│   │   ├── groupRoutes.js       # Group Directory endpoints
│   │   └── webhook.js           # Webhook routes
│   └── public/                   # Web interface files
│       ├── login.html           # Admin login page
│       ├── table.html           # Main Message Table view
│       ├── dashboard.html       # Group & Chat Streams view
│       ├── group_page.html      # Group Directory view
│       ├── media_rotation.html  # Media Retention & Cleanup view
│       ├── qr.html              # Session & QR pairing view
│       ├── how_it_works.html    # Interactive architecture & telemetry guide
│       ├── css/
│       │   └── styles.css       # Light/Dark design system tokens
│       └── js/
│           ├── ui-shell.js      # Shared navigation shell & Alert Test modal
│           └── main.js          # Group Streams client logic
├── .env                          # Environment variables
└── package.json                  # Project dependencies
```


## Troubleshooting

### Wasender API Issues

- **QR Code Not Loading**: Visit `/qr` endpoint and ensure Wasender API credentials are correct
- **Authentication Failed**: Check your Wasender API key and personal access token
- **Session Disconnected**: The system will automatically attempt to reconnect via Wasender API
- **Webhook Not Receiving Events**: Verify webhook URL is correctly configured in Wasender dashboard

### Database Connection Issues

- **Connection Refused**: Check your MySQL server is running and credentials are correct
- **Table Not Found**: The application will automatically create tables on startup

### Common Errors

- **TypeError: this.client.getWid is not a function**: This is fixed by using `client.info.wid.user` instead
- **EADDRINUSE**: The port is already in use, change the PORT in .env file

## Performance Optimization

- The system implements connection pooling for database operations
- Message batching is used for high-volume scenarios
- Pagination is implemented for large message sets
- Indexes are created on frequently queried fields

## Development

Run tests:

```bash
npm test
```

Development mode with auto-restart:

```bash
npm run dev
```

## License

ISC
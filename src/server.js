/**
 * Express Server
 * Handles web interface and API endpoints
 */

const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const path = require('path');
const cors = require('cors');
const helmet = require('helmet');
const apiRoutes = require('./routes/api');
const createWebhookRouter = require('./routes/webhook');
const healthRoutes = require('./routes/healthRoutes');
const SecurityService = require('./security/securityService');
const { createSecurityMiddleware, requireAdmin, requireCsrf, sanitizeRedirectTarget } = require('./security/securityMiddleware');
const createAuthRouter = require('./routes/authRoutes');
const createSecurityAdminRouter = require('./routes/securityAdminRoutes');

class Server {
  /**
   * Constructor
   * @param {Object} dbService - Database service
   * @param {Object} documentViewerService - Document viewer service
   * @param {Object} sessionManager - SessionManager for Wasender integration
   * @param {Object} webhookHandler - WebhookHandler for processing webhooks
   * @param {Object} wasenderClient - WasenderClient for API calls (optional, extracted from webhookHandler if not provided)
   * @param {Object} options - Optional server configuration (e.g. securityDbPath)
   */
  constructor(dbService, documentViewerService = null, sessionManager = null, webhookHandler = null, wasenderClient = null, options = {}) {
    this.dbService = dbService;
    this.documentViewerService = documentViewerService;
    this.sessionManager = sessionManager;
    this.webhookHandler = webhookHandler;
    
    // Extract wasenderClient from webhookHandler if not provided directly
    this.wasenderClient = wasenderClient || (webhookHandler?.groupMessageMonitor?.wasenderClient);
    
    this.app = express();
    this.server = http.createServer(this.app);
    this.io = socketIo(this.server);
    this.port = process.env.PORT || 3000;
    this.securityService = options.securityService || new SecurityService({ dbPath: options.securityDbPath });

    this.setupMiddleware();
    this.setupRoutes();
    this.setupSocketHandlers();
  }
  
  /**
   * Set up Express middleware
   */
  setupMiddleware() {
    this.app.disable('x-powered-by');
    this.app.use(helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", "data:", "blob:"],
          connectSrc: ["'self'", "ws:", "wss:"],
          fontSrc: ["'self'", "data:"],
          objectSrc: ["'none'"],
          frameAncestors: ["'self'"]
        }
      },
      crossOriginEmbedderPolicy: false
    }));

    // Trust only configured proxies when resolving X-Forwarded-For
    this.app.set('trust proxy', this.securityService.getTrustedProxies());
    
    // Enable CORS strictly for configured origins with credentials
    const configuredOrigins = process.env.CORS_ORIGIN
      ? process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean)
      : [];
    const allowedOrigins = [
      'http://localhost:8080',
      'http://localhost:9000',
      'http://localhost:3000',
      'http://127.0.0.1:3000',
      'https://search.matrixupp.com',
      ...configuredOrigins
    ];

    this.app.use(cors({
      origin: (origin, callback) => {
        if (!origin || allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(null, false);
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: [
        'Origin',
        'X-Requested-With',
        'Content-Type',
        'Accept',
        'Authorization',
        'X-API-Key',
        'X-CSRF-Token',
        'ngrok-skip-browser-warning',
        'User-Agent',
        'X-Webhook-Signature'
      ]
    }));

    // Central SQLite-backed IP allowlist, auth/MFA, endpoint control, rate limit, and sanitized request logger
    this.app.use(createSecurityMiddleware(this.securityService));

    // Serve static assets (CSS, shared JS, login page) without auto-serving index.html
    this.app.use(express.static(path.join(__dirname, 'public'), { index: false }));

    // Serve attachment files (authenticated & authorized via security middleware)
    this.app.use('/attachments', express.static(process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments')));
    
    // Parse JSON request bodies
    this.app.use(express.json({
      limit: '10mb',
      verify: (req, res, buf) => {
        if (req.path.startsWith('/webhook/')) {
          req.rawBody = buf;
        }
      }
    }));
  }
  
  /**
   * Set up routes
   */
  setupRoutes() {
    // Public authentication page & auth endpoints
    this.app.get('/login', (req, res) => {
      const session = req.securitySession || this.securityService.getSessionFromRequest(req);
      if (session && (!session.mfaRequired || session.mfaVerified)) {
        return res.redirect(sanitizeRedirectTarget(req.query.next));
      }
      return res.sendFile(path.join(__dirname, 'public', 'login.html'));
    });
    this.app.get('/login.html', (req, res) => {
      const session = req.securitySession || this.securityService.getSessionFromRequest(req);
      if (session && (!session.mfaRequired || session.mfaVerified)) {
        return res.redirect(sanitizeRedirectTarget(req.query.next));
      }
      return res.sendFile(path.join(__dirname, 'public', 'login.html'));
    });
    this.app.use('/api/auth', createAuthRouter(this.securityService, this.dbService));

    // Admin Security Control Page & API (served outside src/public, behind IP + Admin + MFA + CSRF)
    this.app.get('/admin/security', requireAdmin, (req, res) => {
      return res.sendFile(path.join(__dirname, 'views', 'admin_security.html'));
    });
    this.app.get('/admin/security.js', requireAdmin, (req, res) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      return res.sendFile(path.join(__dirname, 'views', 'admin_security.js'));
    });
    this.app.use('/api/admin/security', createSecurityAdminRouter(this.securityService));

    // Public liveness probes & protected detailed telemetry (all gated by central securityMiddleware)
    this.app.use('/', healthRoutes);

    // Webhook routes
    this.app.use('/webhook', createWebhookRouter(this.sessionManager, this.dbService, this.wasenderClient, this.webhookHandler));

    // State-changing API CSRF protection for session cookies (API key clients bypass safely inside requireCsrf)
    this.app.use('/api', (req, res, next) => {
      if (req.path.startsWith('/auth/') || req.path.startsWith('/admin/security')) {
        return next();
      }
      return requireCsrf(req, res, next);
    });

    // Protected API routes
    this.app.use('/api', apiRoutes(this.dbService, this.documentViewerService, this.sessionManager));

    // Media serving routes
    const mediaRoutes = require('./routes/media');
    this.app.use('/api/media', mediaRoutes);

    // Media queue monitoring routes
    const mediaQueueRoutes = require('./routes/mediaQueue');
    this.app.use('/api/queue', mediaQueueRoutes);

    // Media rotation and retention routes (admin-only trigger)
    const mediaRotationRoutes = require('./routes/mediaRotationRoutes');
    this.app.use('/api/media-rotation', (req, res, next) => {
      if (req.method !== 'GET' && req.path === '/trigger') {
        return requireAdmin(req, res, next);
      }
      return next();
    }, mediaRotationRoutes);

    // Group management routes (admin-only delete)
    const groupRoutes = require('./routes/groupRoutes');
    this.app.use('/api/groups', (req, res, next) => {
      if (req.method === 'DELETE') {
        return requireAdmin(req, res, next);
      }
      return next();
    }, groupRoutes);

    // Make database service available to routes
    this.app.set('databaseService', this.dbService);

    // Document viewing routes (already gated by central securityMiddleware)
    if (this.documentViewerService) {
      this.setupDocumentRoutes();
    }

    // Main route (Table View)
    this.app.get('/', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/table', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/table.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/index.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'index.html'));
    });

    // Dashboard view route
    this.app.get('/dashboard.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
    });

    // QR code authentication route
    this.app.get('/qr', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'qr.html'));
    });

    // Group management page route
    this.app.get('/group_page.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'group_page.html'));
    });

    // Media rotation and cleanup page route
    this.app.get('/media_rotation.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'media_rotation.html'));
    });
    this.app.get('/media-rotation', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'media_rotation.html'));
    });

    // Live architecture & documentation guide route
    this.app.get('/how-it-works', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'how_it_works.html'));
    });
    this.app.get('/how_it_works.html', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'how_it_works.html'));
    });

    // Register known endpoint catalog for the Security Control UI
    this.securityService.registerKnownEndpoints([
      'GET /',
      'GET /table',
      'GET /table.html',
      'GET /index.html',
      'GET /dashboard.html',
      'GET /qr',
      'GET /group_page.html',
      'GET /media_rotation.html',
      'GET /how-it-works',
      'GET /admin/security',
      'GET /api/messages',
      'GET /api/groups',
      'GET /api/groups/database',
      'DELETE /api/groups/:groupId',
      'GET /api/status',
      'GET /api/media/*',
      'GET /api/queue/*',
      'GET /api/media-rotation/*',
      'POST /api/media-rotation/trigger',
      'POST /api/cleanup/trigger',
      'POST /api/alerts/test',
      'POST /api/wasender/reconnect',
      'POST /api/wasender/disconnect',
      'POST /api/whatsapp/force-logout',
      'POST /api/whatsapp/refresh-qr',
      'GET /api/documents/*',
      'POST /webhook/wasender',
      'GET /health',
      'GET /api/health',
      'GET /api/admin/security/*'
    ]);
  }
  
  /**
   * Set up document viewing routes
   */
  setupDocumentRoutes() {
    const fs = require('fs');
    
    // PDF preview route
    this.app.get('/api/documents/preview/pdf/:path', async (req, res) => {
      try {
        const relativePath = decodeURIComponent(req.params.path);
        const docInfo = await this.documentViewerService.getDocumentInfo(relativePath);
        
        if (!docInfo || !fs.existsSync(docInfo.absolutePath)) {
          return res.status(404).json({ error: 'Document not found' });
        }
        
        if (docInfo.extension !== 'pdf') {
          return res.status(400).json({ error: 'Not a PDF file' });
        }
        
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `inline; filename="${docInfo.filename}"`);
        
        const fileStream = fs.createReadStream(docInfo.absolutePath);
        fileStream.on('error', (streamErr) => {
          console.error('Error streaming PDF:', streamErr);
          if (!res.headersSent) {
            res.status(500).json({ error: 'Error serving PDF' });
          } else {
            res.destroy();
          }
        });
        fileStream.pipe(res);
      } catch (error) {
        console.error('Error serving PDF:', error);
        res.status(500).json({ error: 'Error serving PDF' });
      }
    });
    
    // Text file preview route
    this.app.get('/api/documents/preview/text/:path', async (req, res) => {
      try {
        const relativePath = decodeURIComponent(req.params.path);
        const content = await this.documentViewerService.getTextContent(relativePath);
        
        if (!content) {
          return res.status(404).json({ error: 'Document not found or cannot read content' });
        }
        
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.send(content);
      } catch (error) {
        console.error('Error serving text file:', error);
        res.status(500).json({ error: 'Error serving text file' });
      }
    });
    
    // Office document preview route (redirect to download)
    this.app.get('/api/documents/preview/office/:path', async (req, res) => {
      try {
        const relativePath = decodeURIComponent(req.params.path);
        const downloadUrl = this.documentViewerService.getDownloadUrl(relativePath);
        
        // For office documents, redirect to download since they need external viewers
        res.json({
          message: 'Office documents require external viewer',
          downloadUrl: downloadUrl,
          suggestion: 'Please download the file to view it in Microsoft Office or compatible application'
        });
      } catch (error) {
        console.error('Error handling office document:', error);
        res.status(500).json({ error: 'Error handling office document' });
      }
    });
    
    // Document download route
    this.app.get('/api/documents/download/:path', async (req, res) => {
      try {
        const relativePath = decodeURIComponent(req.params.path);
        const docInfo = await this.documentViewerService.getDocumentInfo(relativePath);
        
        if (!docInfo || !fs.existsSync(docInfo.absolutePath)) {
          return res.status(404).json({ error: 'Document not found' });
        }
        
        res.setHeader('Content-Type', docInfo.mimeType);
        res.setHeader('Content-Disposition', `attachment; filename="${docInfo.filename}"`);
        res.setHeader('Content-Length', docInfo.size);
        
        const fileStream = fs.createReadStream(docInfo.absolutePath);
        fileStream.on('error', (streamErr) => {
          console.error('Error streaming document:', streamErr);
          if (!res.headersSent) {
            res.status(500).json({ error: 'Error downloading document' });
          } else {
            res.destroy();
          }
        });
        fileStream.pipe(res);
      } catch (error) {
        console.error('Error downloading document:', error);
        res.status(500).json({ error: 'Error downloading document' });
      }
    });
    
    // Document info route
    this.app.get('/api/documents/info/:path', async (req, res) => {
      try {
        const relativePath = decodeURIComponent(req.params.path);
        const docInfo = await this.documentViewerService.getDocumentInfo(relativePath);
        
        if (!docInfo) {
          return res.status(404).json({ error: 'Document not found' });
        }
        
        res.json({
          ...docInfo,
          previewUrl: this.documentViewerService.getPreviewUrl(relativePath),
          downloadUrl: this.documentViewerService.getDownloadUrl(relativePath),
          canPreview: this.documentViewerService.canPreview(relativePath),
          needsExternalViewer: this.documentViewerService.needsExternalViewer(relativePath)
        });
      } catch (error) {
        console.error('Error getting document info:', error);
        res.status(500).json({ error: 'Error getting document info' });
      }
    });
  }

  /**
   * Set up Socket.io event handlers
   */
  setupSocketHandlers() {
    this.io.use((socket, next) => {
      const ip = this.securityService.extractClientIp(socket.request);
      if (this.securityService.isIpControlEnabled()) {
        const ipCheck = this.securityService.checkIpAccess(ip);
        if (!ipCheck.allowed) {
          return next(new Error('Forbidden IP'));
        }
      }
      const session = this.securityService.getSessionFromRequest(socket.request);
      if (!session || session.userStatus !== 'active') {
        return next(new Error('Unauthorized'));
      }
      if (session.mfaRequired && !session.mfaVerified) {
        return next(new Error('MFA Required'));
      }
      const win = this.securityService.isWithinAccessWindow(session.accessStartAt, session.accessEndAt);
      if (!win.ok) {
        return next(new Error('Access window restricted'));
      }
      const ep = this.securityService.checkEndpointControl({ userId: session.userId, method: 'GET', endpoint: '/socket.io/' });
      if (!ep.allowed) {
        return next(new Error('Endpoint access restricted'));
      }
      socket.user = { id: session.userId, username: session.username, role: session.role };
      return next();
    });

    this.io.on('connection', (socket) => {
      console.log('New client connected:', socket.user?.username || 'unknown');
      
      socket.on('disconnect', () => {
        console.log('Client disconnected');
      });
    });
  }
  
  /**
   * Broadcast new message to all connected clients
   * @param {Object} message - Message object
   */
  broadcastNewMessage(message) {
    this.io.emit('new-message', message);
    console.log('Broadcasting new message to clients:', message.id);
  }
  
  /**
   * Start the server
   */
  start() {
    return new Promise((resolve) => {
      this.server.listen(this.port, () => {
        console.log(`Server running on port ${this.port}`);
        console.log(`Web interface available at http://localhost:${this.port}`);
        resolve();
      });
    });
  }
  
  /**
   * Stop the server
   */
  stop() {
    return new Promise((resolve) => {
      try {
        if (this.securityService) this.securityService.close();
      } catch {
        // Ignore close errors
      }
      if (this.server) {
        this.server.close(() => {
          console.log('Server stopped');
          resolve();
        });
      } else {
        resolve();
      }
    });
  }
}

module.exports = Server;
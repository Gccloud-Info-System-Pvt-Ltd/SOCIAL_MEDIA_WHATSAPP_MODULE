/**
 * Express Server
 * Handles web interface and API endpoints
 */

const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const path = require('path');
const cors = require('cors');
const apiRoutes = require('./routes/api');
const createWebhookRouter = require('./routes/webhook');
const healthRoutes = require('./routes/healthRoutes');
const AuthService = require('./services/authService');
const createAuthRouter = require('./routes/authRoutes');
const { requirePageAuth, requireApiAuth } = require('./middleware/authMiddleware');

class Server {
  /**
   * Constructor
   * @param {Object} dbService - Database service
   * @param {Object} documentViewerService - Document viewer service
   * @param {Object} sessionManager - SessionManager for Wasender integration
   * @param {Object} webhookHandler - WebhookHandler for processing webhooks
   * @param {Object} wasenderClient - WasenderClient for API calls (optional, extracted from webhookHandler if not provided)
   */
  constructor(dbService, documentViewerService = null, sessionManager = null, webhookHandler = null, wasenderClient = null) {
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
    this.authService = new AuthService();

    this.setupMiddleware();
    this.setupRoutes();
    this.setupSocketHandlers();
  }
  
  /**
   * Set up Express middleware
   */
  setupMiddleware() {
    // Trust proxy for ngrok and rate limiting (specific to localhost and ngrok)
    this.app.set('trust proxy', ['loopback', 'linklocal', 'uniquelocal']);
    
    // Enable CORS for configured origins with credentials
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
        // Allow same-origin / server-to-server requests with no Origin header
        if (!origin || allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(null, false);
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Origin', 'X-Requested-With', 'Content-Type', 'Accept', 'ngrok-skip-browser-warning', 'User-Agent', 'X-Webhook-Signature']
    }));

    const pageAuth = requirePageAuth(this.authService);
    const apiAuth = requireApiAuth(this.authService);

    // Protect direct HTML page requests before express.static serves them
    this.app.use((req, res, next) => {
      if (req.path === '/login.html') {
        const session = this.authService.getSessionFromRequest(req);
        if (session) {
          return res.redirect(this.authService.sanitizeRedirectTarget(req.query.next));
        }
        return next();
      }
      if (req.path === '/' || req.path.endsWith('.html')) {
        return pageAuth(req, res, next);
      }
      return next();
    });

    // Serve static assets (CSS, JS, login page) without auto-serving index.html bypassing auth
    this.app.use(express.static(path.join(__dirname, 'public'), { index: false }));

    // Serve attachment files (authenticated)
    this.app.use('/attachments', apiAuth, express.static(process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments')));
    
    // Parse JSON request bodies (webhook routes handle their own parsing)
    this.app.use(express.json({
      limit: '10mb', // Increase limit for webhook payloads with media
      verify: (req, res, buf, encoding) => {
        // Store raw body for webhook signature verification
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
    const pageAuth = requirePageAuth(this.authService);
    const apiAuth = requireApiAuth(this.authService);

    // Public authentication page & endpoints
    this.app.get('/login', (req, res) => {
      const session = this.authService.getSessionFromRequest(req);
      if (session) {
        return res.redirect(this.authService.sanitizeRedirectTarget(req.query.next));
      }
      return res.sendFile(path.join(__dirname, 'public', 'login.html'));
    });
    this.app.use('/api/auth', createAuthRouter(this.authService));

    // Public liveness probes; detailed monitoring endpoints require auth
    this.app.use((req, res, next) => {
      const protectedHealthPrefixes = ['/health/detailed', '/health/service', '/metrics', '/alerts', '/service', '/export', '/ready'];
      if (protectedHealthPrefixes.some((prefix) => req.path.startsWith(prefix))) {
        return apiAuth(req, res, next);
      }
      return next();
    });
    this.app.use('/', healthRoutes);

    // Webhook routes (POST /webhook/wasender & GET /webhook/health|/status remain accessible for Wasender; admin metrics/test require auth)
    this.app.use('/webhook', (req, res, next) => {
      if (req.path.startsWith('/metrics') || req.path === '/test') {
        return apiAuth(req, res, next);
      }
      return next();
    }, createWebhookRouter(this.sessionManager, this.dbService, this.wasenderClient, this.webhookHandler));

    // Protected API routes
    this.app.use('/api', apiAuth, apiRoutes(this.dbService, this.documentViewerService, this.sessionManager));

    // Media serving routes
    const mediaRoutes = require('./routes/media');
    this.app.use('/api/media', apiAuth, mediaRoutes);

    // Media queue monitoring routes
    const mediaQueueRoutes = require('./routes/mediaQueue');
    this.app.use('/api/queue', apiAuth, mediaQueueRoutes);

    // Media rotation and retention routes
    const mediaRotationRoutes = require('./routes/mediaRotationRoutes');
    this.app.use('/api/media-rotation', apiAuth, mediaRotationRoutes);

    // Group management routes
    const groupRoutes = require('./routes/groupRoutes');
    this.app.use('/api/groups', apiAuth, groupRoutes);

    // Make database service available to routes
    this.app.set('databaseService', this.dbService);

    // Document viewing routes (protected)
    if (this.documentViewerService) {
      this.app.use('/api/documents', apiAuth);
      this.setupDocumentRoutes();
    }

    // Main route (Table View)
    this.app.get('/', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/table', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/table.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'table.html'));
    });

    this.app.get('/index.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'index.html'));
    });

    // Dashboard view route
    this.app.get('/dashboard.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
    });

    // QR code authentication route
    this.app.get('/qr', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'qr.html'));
    });

    // Group management page route
    this.app.get('/group_page.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'group_page.html'));
    });

    // Media rotation and cleanup page route
    this.app.get('/media_rotation.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'media_rotation.html'));
    });
    this.app.get('/media-rotation', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'media_rotation.html'));
    });

    // Live architecture & documentation guide route
    this.app.get('/how-it-works', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'how_it_works.html'));
    });
    this.app.get('/how_it_works.html', pageAuth, (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'how_it_works.html'));
    });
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
      const session = this.authService.getSessionFromRequest(socket.request);
      if (!session) {
        return next(new Error('Unauthorized'));
      }
      socket.user = { username: session.sub, role: session.role || 'admin' };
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
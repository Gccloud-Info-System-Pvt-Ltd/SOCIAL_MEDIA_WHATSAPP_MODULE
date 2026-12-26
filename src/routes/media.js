/**
 * Media API Routes
 * Serves downloaded WhatsApp media files as byte arrays
 */

const express = require('express');
const path = require('path');
const fs = require('fs').promises;
const { getServiceLogger } = require('../services/loggingService');

const router = express.Router();
const logger = getServiceLogger('media-api');
const ALLOWED_TYPES = ['images', 'videos', 'audio', 'documents'];

/**
 * Safely resolve a path inside mediaDirectory preventing traversal and absolute escapes.
 */
function resolveSafeMediaPath(mediaDirectory, ...segments) {
    const resolvedBase = path.resolve(mediaDirectory);
    for (const seg of segments) {
        if (!seg || typeof seg !== 'string' || seg.includes('\0') || path.isAbsolute(seg)) {
            return null;
        }
    }
    const resolvedTarget = path.resolve(resolvedBase, ...segments);
    const baseWithSep = resolvedBase.endsWith(path.sep) ? resolvedBase : `${resolvedBase}${path.sep}`;
    if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(baseWithSep)) {
        return null;
    }
    return resolvedTarget;
}

function sanitizeHeaderFilename(name) {
    return String(name || 'file').replace(/["\\\r\n;]/g, '_');
}

/**
 * Serve media files by relative path
 * GET /api/media/file?path=images/filename.jpg
 */
router.get('/file', async (req, res) => {
    try {
        const { path: relativePath } = req.query;
        
        if (!relativePath || typeof relativePath !== 'string') {
            return res.status(400).json({
                error: 'Missing path parameter'
            });
        }

        const mediaDirectory = process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments');
        const resolvedPath = resolveSafeMediaPath(mediaDirectory, relativePath);
        if (!resolvedPath) {
            return res.status(403).json({
                error: 'Access denied'
            });
        }

        // Verify realpath against symlink escape
        const resolvedMediaDir = await fs.realpath(path.resolve(mediaDirectory)).catch(() => path.resolve(mediaDirectory));
        let realTarget;
        try {
            realTarget = await fs.realpath(resolvedPath);
        } catch {
            return res.status(404).json({
                error: 'Media file not found'
            });
        }
        const realBaseWithSep = resolvedMediaDir.endsWith(path.sep) ? resolvedMediaDir : `${resolvedMediaDir}${path.sep}`;
        if (!realTarget.startsWith(realBaseWithSep)) {
            return res.status(403).json({
                error: 'Access denied'
            });
        }

        // Get file stats and serve
        const stats = await fs.stat(realTarget);
        if (!stats.isFile()) {
            return res.status(404).json({ error: 'Media file not found' });
        }
        const mimeType = getMimeType(path.basename(realTarget));
        
        res.setHeader('Content-Type', mimeType);
        res.setHeader('Content-Length', stats.size);
        res.setHeader('Cache-Control', 'private, max-age=3600');
        res.setHeader('Content-Disposition', `inline; filename="${sanitizeHeaderFilename(path.basename(realTarget))}"`);
        
        const fileBuffer = await fs.readFile(realTarget);
        res.send(fileBuffer);

    } catch (error) {
        logger.error('Error serving media file by path', {
            error: error.message
        });
        res.status(500).json({ error: 'Internal server error' });
    }
});

/**
 * Serve media files by type and filename
 * GET /api/media/:type/:filename
 */
router.get('/:type/:filename', async (req, res) => {
    try {
        const { type, filename } = req.params;
        const mediaDirectory = process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments');
        
        if (!ALLOWED_TYPES.includes(type)) {
            return res.status(400).json({
                error: 'Invalid media type',
                allowedTypes: ALLOWED_TYPES
            });
        }

        const safeFileName = path.basename(String(filename || ''));
        if (!safeFileName || safeFileName !== filename) {
            return res.status(403).json({ error: 'Access denied' });
        }

        const filePath = resolveSafeMediaPath(mediaDirectory, type, safeFileName);
        if (!filePath) {
            return res.status(403).json({ error: 'Access denied' });
        }

        let realTarget;
        try {
            const realBase = await fs.realpath(path.resolve(mediaDirectory));
            realTarget = await fs.realpath(filePath);
            const baseWithSep = realBase.endsWith(path.sep) ? realBase : `${realBase}${path.sep}`;
            if (!realTarget.startsWith(baseWithSep)) {
                return res.status(403).json({ error: 'Access denied' });
            }
        } catch {
            return res.status(404).json({
                error: 'Media file not found'
            });
        }

        const stats = await fs.stat(realTarget);
        if (!stats.isFile()) {
            return res.status(404).json({ error: 'Media file not found' });
        }
        
        const mimeType = getMimeType(safeFileName);
        res.setHeader('Content-Type', mimeType);
        res.setHeader('Content-Length', stats.size);
        res.setHeader('Cache-Control', 'private, max-age=3600');
        res.setHeader('Content-Disposition', `inline; filename="${sanitizeHeaderFilename(safeFileName)}"`);

        const fileBuffer = await fs.readFile(realTarget);
        
        logger.debug('Media file served', {
            filename,
            type,
            size: stats.size,
            mimeType
        });

        res.send(fileBuffer);

    } catch (error) {
        logger.error('Error serving media file', {
            error: error.message,
            params: req.params
        });

        res.status(500).json({
            error: 'Internal server error'
        });
    }
});

/**
 * Get media file info without downloading
 * GET /api/media/:type/:filename/info
 */
router.get('/:type/:filename/info', async (req, res) => {
    try {
        const { type, filename } = req.params;
        if (!ALLOWED_TYPES.includes(type)) {
            return res.status(400).json({ error: 'Invalid media type', allowedTypes: ALLOWED_TYPES });
        }
        const safeFileName = path.basename(String(filename || ''));
        if (!safeFileName || safeFileName !== filename) {
            return res.status(403).json({ error: 'Access denied' });
        }
        const mediaDirectory = process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments');
        const filePath = resolveSafeMediaPath(mediaDirectory, type, safeFileName);
        if (!filePath) {
            return res.status(403).json({ error: 'Access denied' });
        }
        
        // Check if file exists
        try {
            const stats = await fs.stat(filePath);
            const mimeType = getMimeType(safeFileName);
            
            res.json({
                filename: safeFileName,
                type,
                size: stats.size,
                mimeType,
                created: stats.birthtime,
                modified: stats.mtime,
                downloadUrl: `/api/media/${type}/${encodeURIComponent(safeFileName)}`
            });
        } catch (error) {
            res.status(404).json({
                error: 'Media file not found'
            });
        }

    } catch (error) {
        logger.error('Error getting media file info', {
            error: error.message
        });

        res.status(500).json({
            error: 'Internal server error'
        });
    }
});

/**
 * List media files by type
 * GET /api/media/:type
 */
router.get('/:type', async (req, res) => {
    try {
        const { type } = req.params;
        const mediaDirectory = process.env.ATTACHMENT_PATH || path.join(process.cwd(), 'attachments');
        
        if (!ALLOWED_TYPES.includes(type)) {
            return res.status(400).json({
                error: 'Invalid media type',
                allowedTypes: ALLOWED_TYPES
            });
        }
        const typeDirectory = resolveSafeMediaPath(mediaDirectory, type);
        if (!typeDirectory) {
            return res.status(403).json({ error: 'Access denied' });
        }

        try {
            const files = await fs.readdir(typeDirectory);
            const fileList = [];

            for (const file of files) {
                const filePath = path.join(typeDirectory, file);
                const stats = await fs.stat(filePath);
                
                fileList.push({
                    filename: file,
                    size: stats.size,
                    mimeType: getMimeType(file),
                    created: stats.birthtime,
                    downloadUrl: `/api/media/${type}/${file}`
                });
            }

            res.json({
                type,
                count: fileList.length,
                files: fileList
            });

        } catch (error) {
            res.status(404).json({
                error: 'Media directory not found'
            });
        }

    } catch (error) {
        logger.error('Error listing media files', {
            error: error.message,
            type: req.params.type
        });

        res.status(500).json({
            error: 'Internal server error'
        });
    }
});

/**
 * Get MIME type from filename
 */
function getMimeType(filename) {
    const ext = path.extname(filename).toLowerCase();
    
    const mimeTypes = {
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.png': 'image/png',
        '.gif': 'image/gif',
        '.webp': 'image/webp',
        '.mp4': 'video/mp4',
        '.avi': 'video/avi',
        '.mov': 'video/quicktime',
        '.mp3': 'audio/mpeg',
        '.wav': 'audio/wav',
        '.ogg': 'audio/ogg',
        '.pdf': 'application/pdf',
        '.doc': 'application/msword',
        '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        '.txt': 'text/plain'
    };

    return mimeTypes[ext] || 'application/octet-stream';
}

module.exports = router;
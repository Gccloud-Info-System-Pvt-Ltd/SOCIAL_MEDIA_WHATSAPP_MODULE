/**
 * Media Rotation API Routes
 * Endpoints for analyzing and triggering retention-based rotation/deletion of media files.
 */

const express = require('express');
const MediaRotationService = require('../services/mediaRotationService');
const { getServiceLogger } = require('../services/loggingService');

const router = express.Router();
const logger = getServiceLogger('media-rotation-api');
const rotationService = new MediaRotationService();

/**
 * Get retention statistics (Dry Run / Scan)
 * GET /api/media-rotation/stats?days=90
 */
router.get('/stats', async (req, res) => {
  try {
    const days = parseInt(req.query.days, 10) || 90;
    const categories = req.query.categories ? req.query.categories.split(',') : null;

    logger.info(`Scanning media retention stats for ${days} days`);
    const stats = await rotationService.scanRetentionStats({
      olderThanDays: days,
      categories
    });

    res.json({
      success: true,
      data: stats
    });
  } catch (error) {
    logger.error('Error fetching media rotation stats', { error: error.message });
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to scan media statistics'
    });
  }
});

/**
 * Trigger media rotation / deletion
 * POST /api/media-rotation/trigger
 * Body: { days: 90, dryRun: false, categories: ['images', 'videos', 'documents', 'audio'] }
 */
router.post('/trigger', async (req, res) => {
  try {
    const { days = 90, dryRun = false, categories = [] } = req.body;

    logger.info('Triggering media rotation', { days, dryRun, categories });
    
    // Safety check: require explicit confirmation if dryRun is false
    if (!dryRun && (!req.body.confirmed || req.body.confirmed !== true)) {
      return res.status(400).json({
        success: false,
        error: 'Confirmation is required to execute permanent deletion. Pass { confirmed: true } in the request body.'
      });
    }

    const result = await rotationService.executeRotation({
      olderThanDays: parseInt(days, 10) || 90,
      dryRun: Boolean(dryRun),
      categories
    });

    res.json({
      success: true,
      message: dryRun ? 'Dry run completed successfully' : 'Media rotation and cleanup completed successfully',
      data: result
    });
  } catch (error) {
    logger.error('Error executing media rotation', { error: error.message });
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to execute media rotation'
    });
  }
});

/**
 * Get history of past rotations
 * GET /api/media-rotation/history
 */
router.get('/history', async (req, res) => {
  try {
    const history = await rotationService.getHistory();
    res.json({
      success: true,
      data: history
    });
  } catch (error) {
    logger.error('Error getting rotation history', { error: error.message });
    res.status(500).json({
      success: false,
      error: error.message || 'Failed to get rotation history'
    });
  }
});

/**
 * Get current operation status
 * GET /api/media-rotation/status
 */
router.get('/status', (req, res) => {
  res.json({
    success: true,
    data: rotationService.getStatus()
  });
});

module.exports = router;

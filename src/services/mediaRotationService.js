/**
 * Media Rotation Service
 * Handles scanning, age-based rotation, and safe deletion of old media files (images, documents, videos, audio, batches)
 * Supporting configurable retention (default: 90 days) to prevent disk space exhaustion.
 */

const fs = require('fs');
const path = require('path');
const { getServiceLogger } = require('./loggingService');

class MediaRotationService {
  constructor(basePath = null) {
    this.baseAttachmentPath = basePath || process.env.ATTACHMENT_PATH || '/Users/apple1/Downloads/WHATSAPP_DOCS/';
    this.logger = getServiceLogger('media-rotation');
    this.historyFilePath = path.join(__dirname, '../../logs/media-rotation-history.json');
    this.isProcessing = false;
    this.currentOperation = null;
    
    // Ensure logs directory exists
    const logsDir = path.dirname(this.historyFilePath);
    if (!fs.existsSync(logsDir)) {
      try {
        fs.mkdirSync(logsDir, { recursive: true });
      } catch (err) {
        // Ignored if exists
      }
    }
  }

  /**
   * Format byte count to human-readable string
   */
  formatBytes(bytes, decimals = 2) {
    if (!bytes || bytes === 0) return '0 Bytes';
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
  }

  /**
   * Get all relevant media directories inside baseAttachmentPath
   * Handles case-sensitivity on Linux (e.g., images vs IMAGES, videos vs VIDEOS)
   */
  async getMediaDirectories() {
    try {
      if (!fs.existsSync(this.baseAttachmentPath)) {
        this.logger.warn(`Attachment path does not exist: ${this.baseAttachmentPath}`);
        return [];
      }

      const entries = await fs.promises.readdir(this.baseAttachmentPath, { withFileTypes: true });
      return entries
        .filter(entry => entry.isDirectory())
        .map(entry => entry.name);
    } catch (error) {
      this.logger.error('Error reading media base directory', { error: error.message });
      return [];
    }
  }

  /**
   * Scan media files and calculate retention statistics (Dry Run / Analysis)
   * @param {Object} options - { olderThanDays: 90, selectedCategories: [] }
   */
  async scanRetentionStats(options = {}) {
    const olderThanDays = parseInt(options.olderThanDays, 10) || 90;
    const cutoffDate = new Date(Date.now() - (olderThanDays * 24 * 60 * 60 * 1000));
    const selectedCategories = Array.isArray(options.categories) && options.categories.length > 0 
      ? options.categories.map(c => c.toLowerCase()) 
      : null;

    const startTime = Date.now();
    const allDirs = await this.getMediaDirectories();
    
    // Filter directories if categories are specified
    const targetDirs = selectedCategories 
      ? allDirs.filter(d => selectedCategories.includes(d.toLowerCase()))
      : allDirs;

    const stats = {
      basePath: this.baseAttachmentPath,
      olderThanDays,
      cutoffDate: cutoffDate.toISOString(),
      scannedAt: new Date().toISOString(),
      totalFiles: 0,
      totalBytes: 0,
      eligibleFiles: 0,
      eligibleBytes: 0,
      directories: {},
      sampleEligibleFiles: [],
      scanDurationMs: 0
    };

    for (const dirName of targetDirs) {
      const dirPath = path.join(this.baseAttachmentPath, dirName);
      const dirStats = {
        name: dirName,
        totalFiles: 0,
        totalBytes: 0,
        eligibleFiles: 0,
        eligibleBytes: 0
      };

      await this._scanDirectoryRecursive(dirPath, cutoffDate, dirStats, stats.sampleEligibleFiles);

      stats.totalFiles += dirStats.totalFiles;
      stats.totalBytes += dirStats.totalBytes;
      stats.eligibleFiles += dirStats.eligibleFiles;
      stats.eligibleBytes += dirStats.eligibleBytes;
      
      dirStats.formattedTotalSize = this.formatBytes(dirStats.totalBytes);
      dirStats.formattedEligibleSize = this.formatBytes(dirStats.eligibleBytes);
      stats.directories[dirName] = dirStats;
    }

    stats.formattedTotalSize = this.formatBytes(stats.totalBytes);
    stats.formattedEligibleSize = this.formatBytes(stats.eligibleBytes);
    stats.scanDurationMs = Date.now() - startTime;

    return stats;
  }

  /**
   * Helper to recursively scan a directory
   */
  async _scanDirectoryRecursive(dirPath, cutoffDate, dirStats, sampleList) {
    try {
      const items = await fs.promises.readdir(dirPath, { withFileTypes: true });

      for (const item of items) {
        const itemPath = path.join(dirPath, item.name);

        if (item.isDirectory()) {
          await this._scanDirectoryRecursive(itemPath, cutoffDate, dirStats, sampleList);
        } else if (item.isFile()) {
          try {
            const fileStat = await fs.promises.stat(itemPath);
            const fileSize = fileStat.size;
            const mtime = fileStat.mtime;

            dirStats.totalFiles++;
            dirStats.totalBytes += fileSize;

            if (mtime < cutoffDate) {
              dirStats.eligibleFiles++;
              dirStats.eligibleBytes += fileSize;

              if (sampleList.length < 50) {
                const ageDays = Math.floor((Date.now() - mtime.getTime()) / (24 * 60 * 60 * 1000));
                sampleList.push({
                  filename: item.name,
                  directory: dirStats.name,
                  relativePath: path.relative(this.baseAttachmentPath, itemPath),
                  size: fileSize,
                  formattedSize: this.formatBytes(fileSize),
                  lastModified: mtime.toISOString(),
                  ageDays
                });
              }
            }
          } catch (fileErr) {
            // File might have been removed or locked, continue
          }
        }
      }
    } catch (err) {
      this.logger.error(`Error scanning directory ${dirPath}`, { error: err.message });
    }
  }

  /**
   * Execute actual deletion / rotation of media files older than cutoff
   * @param {Object} options - { olderThanDays: 90, dryRun: false, categories: [], maxFiles: null }
   */
  async executeRotation(options = {}) {
    if (this.isProcessing) {
      throw new Error('A media rotation or scan operation is already in progress.');
    }

    this.isProcessing = true;
    const olderThanDays = parseInt(options.olderThanDays, 10) || 90;
    const dryRun = options.dryRun === true;
    const cutoffDate = new Date(Date.now() - (olderThanDays * 24 * 60 * 60 * 1000));
    const selectedCategories = Array.isArray(options.categories) && options.categories.length > 0 
      ? options.categories.map(c => c.toLowerCase()) 
      : null;

    const startTime = Date.now();
    const runId = require('crypto').randomBytes(6).toString('hex');

    this.currentOperation = {
      runId,
      startTime: new Date().toISOString(),
      olderThanDays,
      dryRun,
      status: 'RUNNING',
      filesProcessed: 0,
      filesDeleted: 0,
      bytesFreed: 0,
      directoriesCleaned: []
    };

    const result = {
      runId,
      olderThanDays,
      cutoffDate: cutoffDate.toISOString(),
      dryRun,
      startedAt: new Date().toISOString(),
      filesDeleted: 0,
      bytesFreed: 0,
      formattedBytesFreed: '0 Bytes',
      directories: {},
      errors: [],
      durationMs: 0,
      success: true
    };

    try {
      this.logger.info(`Starting media rotation [RunID: ${runId}]`, { olderThanDays, dryRun });

      const allDirs = await this.getMediaDirectories();
      const targetDirs = selectedCategories 
        ? allDirs.filter(d => selectedCategories.includes(d.toLowerCase()))
        : allDirs;

      for (const dirName of targetDirs) {
        const dirPath = path.join(this.baseAttachmentPath, dirName);
        const dirResult = {
          name: dirName,
          filesDeleted: 0,
          bytesFreed: 0,
          errorsCount: 0
        };

        await this._deleteDirectoryRecursive(dirPath, cutoffDate, dryRun, dirResult, result.errors);

        result.filesDeleted += dirResult.filesDeleted;
        result.bytesFreed += dirResult.bytesFreed;
        dirResult.formattedBytesFreed = this.formatBytes(dirResult.bytesFreed);
        result.directories[dirName] = dirResult;
        
        this.currentOperation.filesDeleted = result.filesDeleted;
        this.currentOperation.bytesFreed = result.bytesFreed;
      }

      result.formattedBytesFreed = this.formatBytes(result.bytesFreed);
      result.durationMs = Date.now() - startTime;
      result.completedAt = new Date().toISOString();

      this.logger.info(`Media rotation completed [RunID: ${runId}]`, {
        filesDeleted: result.filesDeleted,
        bytesFreed: result.formattedBytesFreed,
        durationMs: result.durationMs,
        dryRun
      });

      // Save to history log
      await this._saveHistoryRecord({
        runId,
        timestamp: result.completedAt,
        olderThanDays,
        dryRun,
        filesDeleted: result.filesDeleted,
        bytesFreed: result.bytesFreed,
        formattedBytesFreed: result.formattedBytesFreed,
        durationMs: result.durationMs,
        directories: Object.keys(result.directories)
      });

      return result;
    } catch (error) {
      result.success = false;
      result.error = error.message;
      result.durationMs = Date.now() - startTime;
      this.logger.error(`Media rotation failed [RunID: ${runId}]`, { error: error.message });
      throw error;
    } finally {
      this.isProcessing = false;
      this.currentOperation = null;
    }
  }

  /**
   * Helper to recursively delete eligible files
   */
  async _deleteDirectoryRecursive(dirPath, cutoffDate, dryRun, dirResult, errorsList) {
    try {
      const items = await fs.promises.readdir(dirPath, { withFileTypes: true });

      for (const item of items) {
        const itemPath = path.join(dirPath, item.name);

        if (item.isDirectory()) {
          await this._deleteDirectoryRecursive(itemPath, cutoffDate, dryRun, dirResult, errorsList);
          
          // Optionally clean empty subdirectories (skip base category directories)
          try {
            const remaining = await fs.promises.readdir(itemPath);
            if (remaining.length === 0 && !dryRun) {
              await fs.promises.rmdir(itemPath);
            }
          } catch (e) {
            // Ignored
          }
        } else if (item.isFile()) {
          try {
            const fileStat = await fs.promises.stat(itemPath);
            if (fileStat.mtime < cutoffDate) {
              const fileSize = fileStat.size;

              if (!dryRun) {
                await fs.promises.unlink(itemPath);
              }

              dirResult.filesDeleted++;
              dirResult.bytesFreed += fileSize;
            }
          } catch (err) {
            dirResult.errorsCount++;
            if (errorsList.length < 20) {
              errorsList.push({
                file: itemPath,
                error: err.message
              });
            }
          }
        }
      }
    } catch (err) {
      dirResult.errorsCount++;
      if (errorsList.length < 20) {
        errorsList.push({
          dir: dirPath,
          error: err.message
        });
      }
    }
  }

  /**
   * Save history record to JSON log file
   */
  async _saveHistoryRecord(record) {
    try {
      let history = [];
      if (fs.existsSync(this.historyFilePath)) {
        try {
          const raw = await fs.promises.readFile(this.historyFilePath, 'utf8');
          history = JSON.parse(raw);
          if (!Array.isArray(history)) history = [];
        } catch (e) {
          history = [];
        }
      }

      // Add to beginning of array, keep last 50 runs
      history.unshift(record);
      if (history.length > 50) {
        history = history.slice(0, 50);
      }

      await fs.promises.writeFile(this.historyFilePath, JSON.stringify(history, null, 2), 'utf8');
    } catch (err) {
      this.logger.error('Failed to save rotation history', { error: err.message });
    }
  }

  /**
   * Get history of past rotations
   */
  async getHistory() {
    try {
      if (!fs.existsSync(this.historyFilePath)) {
        return [];
      }
      const raw = await fs.promises.readFile(this.historyFilePath, 'utf8');
      const history = JSON.parse(raw);
      return Array.isArray(history) ? history : [];
    } catch (err) {
      this.logger.error('Failed to read rotation history', { error: err.message });
      return [];
    }
  }

  /**
   * Get current operational status
   */
  getStatus() {
    return {
      isProcessing: this.isProcessing,
      baseAttachmentPath: this.baseAttachmentPath,
      currentOperation: this.currentOperation
    };
  }
}

module.exports = MediaRotationService;

const fs = require('fs');
const path = require('path');
const MediaRotationService = require('../../src/services/mediaRotationService');

describe('MediaRotationService', () => {
  const testBaseDir = path.join(__dirname, '../temp_whatsapp_docs');
  let rotationService;

  beforeAll(() => {
    // Setup test directory structure
    if (fs.existsSync(testBaseDir)) {
      fs.rmSync(testBaseDir, { recursive: true, force: true });
    }
    fs.mkdirSync(path.join(testBaseDir, 'videos'), { recursive: true });
    fs.mkdirSync(path.join(testBaseDir, 'images'), { recursive: true });
    fs.mkdirSync(path.join(testBaseDir, 'documents'), { recursive: true });

    // Create a mock recent file (< 90 days)
    const recentFilePath = path.join(testBaseDir, 'videos', 'recent_video.mp4');
    fs.writeFileSync(recentFilePath, 'recent video content');

    // Create an old file (> 90 days)
    const oldVideoPath = path.join(testBaseDir, 'videos', 'old_video.mp4');
    fs.writeFileSync(oldVideoPath, 'old video content exceeding 90 days');
    
    // Backdate mtime of old file to 100 days ago
    const hundredDaysAgo = new Date(Date.now() - (100 * 24 * 60 * 60 * 1000));
    fs.utimesSync(oldVideoPath, hundredDaysAgo, hundredDaysAgo);

    // Create an old image file (> 90 days)
    const oldImagePath = path.join(testBaseDir, 'images', 'old_image.jpg');
    fs.writeFileSync(oldImagePath, 'old image content');
    fs.utimesSync(oldImagePath, hundredDaysAgo, hundredDaysAgo);

    rotationService = new MediaRotationService(testBaseDir);
  });

  afterAll(() => {
    if (fs.existsSync(testBaseDir)) {
      fs.rmSync(testBaseDir, { recursive: true, force: true });
    }
  });

  test('scanRetentionStats accurately counts files older than 90 days', async () => {
    const stats = await rotationService.scanRetentionStats({ olderThanDays: 90 });

    expect(stats.totalFiles).toBe(3);
    expect(stats.eligibleFiles).toBe(2);
    expect(stats.eligibleBytes).toBeGreaterThan(0);
    expect(stats.directories['videos'].eligibleFiles).toBe(1);
    expect(stats.directories['images'].eligibleFiles).toBe(1);
    expect(stats.directories['documents'].eligibleFiles).toBe(0);
    expect(stats.sampleEligibleFiles.length).toBe(2);
  });

  test('executeRotation with dryRun=true does not delete files', async () => {
    const result = await rotationService.executeRotation({
      olderThanDays: 90,
      dryRun: true
    });

    expect(result.dryRun).toBe(true);
    expect(result.filesDeleted).toBe(2);

    // Verify files still exist on disk
    expect(fs.existsSync(path.join(testBaseDir, 'videos', 'old_video.mp4'))).toBe(true);
    expect(fs.existsSync(path.join(testBaseDir, 'images', 'old_image.jpg'))).toBe(true);
    expect(fs.existsSync(path.join(testBaseDir, 'videos', 'recent_video.mp4'))).toBe(true);
  });

  test('executeRotation with dryRun=false deletes only eligible old files and preserves recent files', async () => {
    const result = await rotationService.executeRotation({
      olderThanDays: 90,
      dryRun: false
    });

    expect(result.dryRun).toBe(false);
    expect(result.filesDeleted).toBe(2);

    // Verify old files are gone
    expect(fs.existsSync(path.join(testBaseDir, 'videos', 'old_video.mp4'))).toBe(false);
    expect(fs.existsSync(path.join(testBaseDir, 'images', 'old_image.jpg'))).toBe(false);

    // Verify recent file is PRESERVED
    expect(fs.existsSync(path.join(testBaseDir, 'videos', 'recent_video.mp4'))).toBe(true);
  });

  test('getHistory returns recorded rotation runs', async () => {
    const history = await rotationService.getHistory();
    expect(Array.isArray(history)).toBe(true);
    expect(history.length).toBeGreaterThan(0);
    expect(history[0].filesDeleted).toBe(2);
  });
});

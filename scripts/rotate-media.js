#!/usr/bin/env node

/**
 * CLI Media Rotation Tool
 * Usage:
 *   node scripts/rotate-media.js --scan --days 90
 *   node scripts/rotate-media.js --execute --days 90
 *   node scripts/rotate-media.js --path /home/gccloud/LINUX_SERVICES/WHATSAPP_DOCS/ --days 90
 */

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const MediaRotationService = require('../src/services/mediaRotationService');

async function main() {
  const args = process.argv.slice(2);
  let days = 90;
  let isScanOnly = false;
  let customPath = null;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--days' && args[i + 1]) {
      days = parseInt(args[i + 1], 10);
      i++;
    } else if (args[i] === '--scan' || args[i] === '--dry-run') {
      isScanOnly = true;
    } else if (args[i] === '--path' && args[i + 1]) {
      customPath = args[i + 1];
      i++;
    }
  }

  const rotationService = new MediaRotationService(customPath);
  console.log('====================================================');
  console.log(`WhatsApp Media Rotation Service`);
  console.log(`Base Path: ${rotationService.baseAttachmentPath}`);
  console.log(`Retention Days: ${days} days`);
  console.log(`Mode: ${isScanOnly ? 'SCAN ONLY (Dry Run)' : 'EXECUTE ROTATION'}`);
  console.log('====================================================\n');

  console.log(`Scanning directory...`);
  const stats = await rotationService.scanRetentionStats({ olderThanDays: days });

  console.log(`\nScan Summary:`);
  console.log(`- Total Files on disk: ${stats.totalFiles.toLocaleString()} (${stats.formattedTotalSize})`);
  console.log(`- Files > ${days} days: ${stats.eligibleFiles.toLocaleString()} (${stats.formattedEligibleSize})`);
  console.log(`- Scan Duration: ${stats.scanDurationMs}ms\n`);

  console.log(`Folder Breakdown:`);
  Object.keys(stats.directories).forEach(dir => {
    const d = stats.directories[dir];
    console.log(`  📁 ${dir.padEnd(15)}: Total: ${d.totalFiles.toString().padStart(6)} (${d.formattedTotalSize.padStart(10)}) | Old: ${d.eligibleFiles.toString().padStart(6)} (${d.formattedEligibleSize.padStart(10)})`);
  });

  if (isScanOnly) {
    console.log('\n[Dry Run] No files deleted. To delete these files, run:');
    console.log(`node scripts/rotate-media.js --days ${days}\n`);
    process.exit(0);
  }

  if (stats.eligibleFiles === 0) {
    console.log(`\nNo files older than ${days} days to delete. Exiting.`);
    process.exit(0);
  }

  console.log(`\nDeleting ${stats.eligibleFiles.toLocaleString()} files older than ${days} days...`);
  const result = await rotationService.executeRotation({ olderThanDays: days, dryRun: false });

  console.log(`\nRotation Complete!`);
  console.log(`- Files Deleted: ${result.filesDeleted.toLocaleString()}`);
  console.log(`- Space Freed: ${result.formattedBytesFreed}`);
  console.log(`- Duration: ${result.durationMs}ms`);
  console.log(`- Run ID: ${result.runId}\n`);
}

main().catch(err => {
  console.error('Fatal Error during media rotation:', err);
  process.exit(1);
});

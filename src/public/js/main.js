/**
 * Main JavaScript for WhatsApp Group Streams (dashboard.html)
 * Safe DOM rendering, Document Preview Modal, Socket.IO updates, and Session Controls.
 */

const socket = io();

const groupsList = document.getElementById('groups-list');
const messagesContainer = document.getElementById('messages-container');
const currentGroupTitle = document.getElementById('current-group');
const messageCountDisplay = document.getElementById('message-count');
const groupSearch = document.getElementById('group-search');

const messageTemplate = document.getElementById('message-template');
const groupTemplate = document.getElementById('group-template');

let currentGroupId = null;
let groups = [];

function notify(msg, type = 'info') {
  if (window.uiShell && typeof window.uiShell.toast === 'function') {
    window.uiShell.toast(msg, type);
  } else {
    console.log(`[${type}]`, msg);
  }
}

function escapeHtml(text) {
  if (window.uiShell && typeof window.uiShell.escapeHtml === 'function') {
    return window.uiShell.escapeHtml(text);
  }
  const div = document.createElement('div');
  div.textContent = text == null ? '' : String(text);
  return div.innerHTML;
}

document.addEventListener('DOMContentLoaded', () => {
  loadGroups();
  setupEventListeners();
  setupSocketHandlers();
  checkWhatsAppStatus();
});

async function loadGroups() {
  try {
    const response = await fetch('/api/groups', { credentials: 'same-origin' });
    if (response.status === 401) {
      window.location.href = '/login?next=' + encodeURIComponent(window.location.pathname);
      return;
    }
    if (!response.ok) throw new Error('Failed to fetch groups');

    groups = await response.json();
    renderGroups(Array.isArray(groups) ? groups : []);
  } catch (error) {
    console.error('Error loading groups:', error);
    if (groupsList) {
      groupsList.innerHTML = '<li class="state-error">Failed to load groups</li>';
    }
  }
}

function renderGroups(groupsData) {
  if (!groupsList) return;
  groupsList.innerHTML = '';

  if (groupsData.length === 0) {
    groupsList.innerHTML = '<li class="state-empty">No groups found</li>';
    return;
  }

  const sorted = [...groupsData].sort((a, b) => {
    return new Date(b.last_message_time || 0) - new Date(a.last_message_time || 0);
  });

  sorted.forEach((group) => {
    const groupElement = createGroupElement(group);
    groupsList.appendChild(groupElement);
  });
}

function createGroupElement(group) {
  const groupItem = document.importNode(groupTemplate.content, true).querySelector('.group-item');

  groupItem.querySelector('.group-name').textContent = group.group_name || 'Unknown Group';
  groupItem.querySelector('.message-count').textContent = `${group.message_count || 0} messages`;
  groupItem.querySelector('.last-message-time').textContent = formatDate(group.last_message_time);
  groupItem.dataset.groupId = group.group_id;
  groupItem.tabIndex = 0;

  if (currentGroupId === group.group_id) {
    groupItem.classList.add('active');
  }

  const selectGroup = () => {
    document.querySelectorAll('.group-item').forEach((item) => item.classList.remove('active'));
    groupItem.classList.add('active');
    currentGroupId = group.group_id;
    if (currentGroupTitle) {
      currentGroupTitle.textContent = group.group_name || 'Unknown Group';
    }
    loadMessages(group.group_id);
  };

  groupItem.addEventListener('click', selectGroup);
  groupItem.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      selectGroup();
    }
  });

  return groupItem;
}

async function loadMessages(groupId) {
  if (messagesContainer) {
    messagesContainer.innerHTML = '<div class="state-loading"><span class="spinner" aria-hidden="true"></span> Loading messages…</div>';
  }

  try {
    const response = await fetch(`/api/messages/${encodeURIComponent(groupId)}`, { credentials: 'same-origin' });
    if (response.status === 401) {
      window.location.href = '/login?next=' + encodeURIComponent(window.location.pathname);
      return;
    }
    const data = await response.json();

    if (data.success) {
      const list = Array.isArray(data.messages) ? data.messages : [];
      if (messageCountDisplay) {
        messageCountDisplay.textContent = `${list.length} message${list.length === 1 ? '' : 's'}`;
      }
      renderMessages(list);
    } else {
      console.error('Failed to load messages:', data.error);
      if (messagesContainer) {
        messagesContainer.innerHTML = '<div class="state-error">Failed to load messages</div>';
      }
    }
  } catch (error) {
    console.error('Error loading messages:', error);
    if (messagesContainer) {
      messagesContainer.innerHTML = '<div class="state-error">Network error loading messages</div>';
    }
  }
}

function renderMessages(messages) {
  if (!messagesContainer) return;
  messagesContainer.innerHTML = '';

  if (messages.length === 0) {
    messagesContainer.innerHTML = '<div class="state-empty">No messages found in this group.</div>';
    return;
  }

  const sortedMessages = [...messages].sort((a, b) => {
    const timestampA = new Date(a.post_timestamp || a.timestamp || 0);
    const timestampB = new Date(b.post_timestamp || b.timestamp || 0);
    return timestampB - timestampA;
  });

  sortedMessages.forEach((message) => {
    const messageElement = createMessageElement(message);
    messagesContainer.appendChild(messageElement);
  });
}

function createMessageElement(message) {
  const messageElement = document.importNode(messageTemplate.content, true).querySelector('.message');

  const senderName = message.author_username || message.author_name || message.sender_name || 'Unknown';
  const messageText = message.post_snippet || message.message_text || '[Empty message]';
  const timestamp = message.post_timestamp || message.timestamp;

  messageElement.querySelector('.sender-name').textContent = senderName;
  messageElement.querySelector('.timestamp').textContent = formatDate(timestamp);

  const messageBody = messageElement.querySelector('.message-body');
  messageBody.textContent = messageText;

  if (message.reply_to_message_id && message.reply_text) {
    const replyElement = document.createElement('div');
    replyElement.className = 'reply-info';

    const replyHeader = document.createElement('div');
    replyHeader.className = 'reply-header';
    replyHeader.textContent = 'Replying to:';

    const replyContent = document.createElement('div');
    replyContent.className = 'reply-content';
    replyContent.textContent = message.reply_text;

    replyElement.appendChild(replyHeader);
    replyElement.appendChild(replyContent);
    messageBody.prepend(replyElement);
  }

  const attachmentsDiv = document.createElement('div');
  attachmentsDiv.className = 'message-attachments';
  let hasAttachments = false;

  const attachmentPaths = [
    { path: message.image_attachment_path, type: 'Image' },
    { path: message.document_attachment_path, type: 'Document' },
    { path: message.video_attachment_path, type: 'Video' },
    { path: message.audio_attachment_path, type: 'Audio' }
  ].filter((att) => att.path);

  attachmentPaths.forEach((att) => {
    const el = createAttachmentElement(att.path, att.type);
    if (el) {
      attachmentsDiv.appendChild(el);
      hasAttachments = true;
    }
  });

  if (Array.isArray(message.commonAttachments) && message.commonAttachments.length > 0) {
    message.commonAttachments.forEach((attachment) => {
      let attachmentPath = null;
      let attachmentType = attachment.attachment_type;

      if (attachment.image_attachment_path) {
        attachmentPath = attachment.image_attachment_path;
        attachmentType = 'image';
      } else if (attachment.document_attachment_path) {
        attachmentPath = attachment.document_attachment_path;
        attachmentType = 'document';
      } else if (attachment.video_attachment_path) {
        attachmentPath = attachment.video_attachment_path;
        attachmentType = 'video';
      } else if (attachment.audio_attachment_path) {
        attachmentPath = attachment.audio_attachment_path;
        attachmentType = 'audio';
      }

      if (attachmentPath) {
        const el = createAttachmentElement(attachmentPath, attachmentType);
        if (el) {
          attachmentsDiv.appendChild(el);
          hasAttachments = true;
        }
      }
    });
  }

  if (hasAttachments) {
    messageBody.appendChild(attachmentsDiv);
  }

  return messageElement;
}

function formatDate(date) {
  if (!date || isNaN(new Date(date))) {
    return 'Unknown date';
  }
  const dateObj = new Date(date);
  if (isNaN(dateObj.getTime())) {
    return 'Unknown date';
  }

  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const yesterday = new Date(today);
  yesterday.setDate(yesterday.getDate() - 1);

  if (dateObj >= today) {
    return `Today at ${dateObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  }
  if (dateObj >= yesterday) {
    return `Yesterday at ${dateObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  }

  return dateObj.toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function setupEventListeners() {
  if (groupSearch) {
    groupSearch.addEventListener('input', () => {
      const searchTerm = groupSearch.value.trim().toLowerCase();
      const filteredGroups = groups.filter((group) => {
        const groupName = (group.group_name || '').toLowerCase();
        return groupName.includes(searchTerm);
      });
      renderGroups(filteredGroups);
    });
  }
}

function setupSocketHandlers() {
  socket.on('new-message', (message) => {
    updateGroupWithNewMessage(message);

    if (currentGroupId === message.groupId && messagesContainer) {
      const messageElement = createMessageElement(message);
      messagesContainer.insertBefore(messageElement, messagesContainer.firstChild);

      if (messageCountDisplay) {
        const currentCount = parseInt(messageCountDisplay.textContent, 10) || 0;
        messageCountDisplay.textContent = `${currentCount + 1} messages`;
      }
    }
  });

  socket.on('whatsapp-status-update', (status) => {
    updateConnectionStatus(status);
  });
}

function updateGroupWithNewMessage(message) {
  const groupIndex = groups.findIndex((group) => group.group_id === message.groupId);

  if (groupIndex !== -1) {
    groups[groupIndex].message_count = (groups[groupIndex].message_count || 0) + 1;
    groups[groupIndex].last_message_time = message.timestamp;
  } else {
    groups.push({
      group_id: message.groupId,
      group_name: message.groupName,
      message_count: 1,
      last_message_time: message.timestamp
    });
  }

  renderGroups(groups);
}

/* Document Preview Modal */
function createDocumentModal() {
  if (document.getElementById('document-modal')) return;

  const modal = document.createElement('div');
  modal.id = 'document-modal';
  modal.className = 'document-modal';
  modal.setAttribute('role', 'dialog');
  modal.setAttribute('aria-modal', 'true');
  modal.innerHTML = `
    <div class="document-modal-content">
      <div class="document-modal-header">
        <h3 class="document-modal-title">Document Preview</h3>
        <button type="button" class="document-modal-close" aria-label="Close document preview">&times;</button>
      </div>
      <div class="document-modal-body">
        <div id="document-preview-content"></div>
      </div>
    </div>
  `;

  document.body.appendChild(modal);

  modal.querySelector('.document-modal-close').addEventListener('click', closeDocumentModal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) {
      closeDocumentModal();
    }
  });
}

function openDocumentModal() {
  const modal = document.getElementById('document-modal');
  if (modal) {
    modal.classList.add('active');
    document.body.style.overflow = 'hidden';
  }
}

function closeDocumentModal() {
  const modal = document.getElementById('document-modal');
  if (modal) {
    modal.classList.remove('active');
    document.body.style.overflow = '';
  }
}

async function previewDocument(relativePath, filename) {
  try {
    createDocumentModal();

    const infoResponse = await fetch(`/api/documents/info/${encodeURIComponent(relativePath)}`, {
      credentials: 'same-origin'
    });
    if (!infoResponse.ok) throw new Error('Failed to get document info');

    const docInfo = await infoResponse.json();
    const modalTitle = document.querySelector('.document-modal-title');
    if (modalTitle) {
      modalTitle.textContent = filename || docInfo.filename || 'Document Preview';
    }

    const previewContent = document.getElementById('document-preview-content');
    previewContent.innerHTML = '';

    if (docInfo.canPreview) {
      if (docInfo.extension === 'pdf') {
        const iframe = document.createElement('iframe');
        iframe.className = 'document-preview';
        iframe.src = docInfo.previewUrl;
        iframe.title = docInfo.filename || 'PDF preview';
        previewContent.appendChild(iframe);
      } else if (['txt', 'csv'].includes(docInfo.extension)) {
        const textResponse = await fetch(docInfo.previewUrl, { credentials: 'same-origin' });
        const textContent = await textResponse.text();
        const pre = document.createElement('div');
        pre.className = 'document-text-preview';
        pre.textContent = textContent;
        previewContent.appendChild(pre);
      }
    } else {
      const box = document.createElement('div');
      box.style.textAlign = 'center';
      box.style.padding = '36px 20px';

      const heading = document.createElement('h3');
      heading.textContent = docInfo.needsExternalViewer ? 'Office Document' : 'File Attachment';

      const desc = document.createElement('p');
      desc.style.color = 'var(--text-secondary)';
      desc.textContent = docInfo.needsExternalViewer
        ? 'This document requires an external viewer such as Microsoft Office or LibreOffice.'
        : 'Inline preview is not available for this file format.';

      const meta = document.createElement('p');
      meta.style.color = 'var(--text-muted)';
      meta.style.fontSize = '0.88rem';
      meta.textContent = `${docInfo.filename || ''} • ${docInfo.sizeFormatted || ''} • ${(docInfo.extension || '').toUpperCase()}`;

      const dlBtn = document.createElement('a');
      dlBtn.href = docInfo.downloadUrl;
      dlBtn.className = 'btn btn-primary';
      dlBtn.textContent = 'Download File';

      box.append(heading, desc, meta, dlBtn);
      previewContent.appendChild(box);
    }

    openDocumentModal();
  } catch (error) {
    console.error('Error previewing document:', error);
    notify('Failed to preview document: ' + error.message, 'error');
  }
}

function downloadDocument(relativePath, filename) {
  const downloadUrl = `/api/documents/download/${encodeURIComponent(relativePath)}`;
  const link = document.createElement('a');
  link.href = downloadUrl;
  link.download = filename || '';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

async function showDocumentInfo(relativePath, filename) {
  try {
    createDocumentModal();
    const response = await fetch(`/api/documents/info/${encodeURIComponent(relativePath)}`, {
      credentials: 'same-origin'
    });
    if (!response.ok) throw new Error('Failed to get document info');

    const docInfo = await response.json();
    const modalTitle = document.querySelector('.document-modal-title');
    if (modalTitle) {
      modalTitle.textContent = filename || docInfo.filename || 'Document Metadata';
    }

    const previewContent = document.getElementById('document-preview-content');
    previewContent.innerHTML = '';

    const pre = document.createElement('div');
    pre.className = 'document-text-preview';
    pre.textContent = [
      `Filename: ${docInfo.filename || 'Unknown'}`,
      `Size: ${docInfo.sizeFormatted || 'Unknown'}`,
      `Type: ${(docInfo.extension || 'unknown').toUpperCase()}`,
      `Modified: ${docInfo.lastModified ? new Date(docInfo.lastModified).toLocaleString() : 'Unknown'}`,
      `Can Preview: ${docInfo.canPreview ? 'Yes' : 'No'}`,
      `External Viewer Required: ${docInfo.needsExternalViewer ? 'Yes' : 'No'}`,
      `Relative Path: ${docInfo.relativePath || ''}`
    ].join('\n');

    previewContent.appendChild(pre);
    openDocumentModal();
  } catch (error) {
    console.error('Error getting document info:', error);
    notify('Failed to get document info: ' + error.message, 'error');
  }
}

function getAttachmentBadgeLabel(extension) {
  if (['jpg', 'jpeg', 'png', 'gif', 'webp'].includes(extension)) return 'IMG';
  if (extension === 'pdf') return 'PDF';
  if (['doc', 'docx'].includes(extension)) return 'DOC';
  if (['xls', 'xlsx'].includes(extension)) return 'XLS';
  if (['ppt', 'pptx'].includes(extension)) return 'PPT';
  if (['mp4', 'avi', 'mov', 'webm'].includes(extension)) return 'VID';
  if (['mp3', 'wav', 'ogg', 'aac'].includes(extension)) return 'AUD';
  return 'FILE';
}

function createAttachmentElement(attachmentPath, type) {
  if (!attachmentPath) return null;

  const attachment = document.createElement('div');
  attachment.className = 'attachment';

  const filename = attachmentPath.split('/').pop() || 'attachment';
  const extension = (filename.includes('.') ? filename.split('.').pop() : '').toLowerCase();

  const header = document.createElement('div');
  header.className = 'attachment-header';

  const info = document.createElement('div');
  info.className = 'attachment-info';

  const iconEl = document.createElement('div');
  iconEl.className = 'attachment-icon mono';
  iconEl.style.fontSize = '0.68rem';
  iconEl.style.fontWeight = '700';
  iconEl.textContent = getAttachmentBadgeLabel(extension);

  const details = document.createElement('div');
  details.className = 'attachment-details';

  const nameEl = document.createElement('div');
  nameEl.className = 'attachment-name';
  nameEl.textContent = filename;

  const metaEl = document.createElement('div');
  metaEl.className = 'attachment-meta';
  metaEl.textContent = `${type}${extension ? ' • ' + extension.toUpperCase() : ''}`;

  details.append(nameEl, metaEl);
  info.append(iconEl, details);

  const actions = document.createElement('div');
  actions.className = 'attachment-actions';

  const viewBtn = document.createElement('button');
  viewBtn.type = 'button';
  viewBtn.className = 'btn-attachment btn-view';
  viewBtn.textContent = 'View';
  viewBtn.addEventListener('click', () => previewDocument(attachmentPath, filename));

  const downloadBtn = document.createElement('button');
  downloadBtn.type = 'button';
  downloadBtn.className = 'btn-attachment btn-download';
  downloadBtn.textContent = 'Download';
  downloadBtn.addEventListener('click', () => downloadDocument(attachmentPath, filename));

  const infoBtn = document.createElement('button');
  infoBtn.type = 'button';
  infoBtn.className = 'btn-attachment btn-info';
  infoBtn.textContent = 'Info';
  infoBtn.addEventListener('click', () => showDocumentInfo(attachmentPath, filename));

  actions.append(viewBtn, downloadBtn, infoBtn);
  header.append(info, actions);
  attachment.appendChild(header);

  const safeSrc = `/attachments/${attachmentPath.split('/').map(encodeURIComponent).join('/')}`;

  if (['jpg', 'jpeg', 'png', 'gif', 'webp'].includes(extension)) {
    const imgPreview = document.createElement('img');
    imgPreview.src = safeSrc;
    imgPreview.className = 'image-attachment';
    imgPreview.alt = filename;
    imgPreview.addEventListener('click', () => previewDocument(attachmentPath, filename));
    attachment.appendChild(imgPreview);
  } else if (['mp4', 'webm', 'ogg'].includes(extension)) {
    const videoPreview = document.createElement('video');
    videoPreview.src = safeSrc;
    videoPreview.className = 'video-attachment';
    videoPreview.controls = true;
    videoPreview.preload = 'metadata';
    attachment.appendChild(videoPreview);
  } else if (['mp3', 'wav', 'ogg', 'aac'].includes(extension)) {
    const audioPreview = document.createElement('audio');
    audioPreview.src = safeSrc;
    audioPreview.className = 'audio-attachment';
    audioPreview.controls = true;
    audioPreview.preload = 'metadata';
    attachment.appendChild(audioPreview);
  }

  return attachment;
}

function createReplyAttachmentElement(replyAttachmentPath, replyAttachmentType, replyText) {
  if (!replyAttachmentPath) return null;

  const replyAttachment = document.createElement('div');
  replyAttachment.className = 'reply-info';

  const label = document.createElement('div');
  label.className = 'reply-header';
  label.textContent = `Replying to ${replyAttachmentType || 'attachment'}:`;

  const fileEl = document.createElement('div');
  fileEl.textContent = replyAttachmentPath.split('/').pop() || replyAttachmentPath;

  replyAttachment.append(label, fileEl);
  if (replyText) {
    const textEl = document.createElement('div');
    textEl.textContent = replyText;
    replyAttachment.appendChild(textEl);
  }
  return replyAttachment;
}

async function triggerDataCleanup() {
  if (!confirm('This will delete old messages and attachments to free up space. Continue?')) return;
  try {
    const response = await fetch('/api/cleanup/trigger', { method: 'POST', credentials: 'same-origin' });
    if (!response.ok) throw new Error('Failed to trigger cleanup');
    notify('Data cleanup started successfully.', 'success');
  } catch (error) {
    notify('Failed to trigger cleanup: ' + error.message, 'error');
  }
}

async function checkWhatsAppStatus() {
  try {
    const response = await fetch('/api/whatsapp/status', { credentials: 'same-origin' });
    if (!response.ok) throw new Error('Failed to fetch status');
    const status = await response.json();
    updateConnectionStatus(status);
  } catch (error) {
    console.error('Error checking WhatsApp status:', error);
    updateConnectionStatus({
      isAuthenticated: false,
      isReady: false,
      message: 'Connection check failed'
    });
  }
}

function updateConnectionStatus(status) {
  const indicator = document.getElementById('connection-indicator');
  const text = document.getElementById('connection-text');
  if (!indicator || !text) return;

  indicator.className = 'status-dot';

  const isAuthenticated = status.isAuthenticated || status.authenticated;
  const isReady = status.isReady || status.ready;
  const architecture = status.architecture || 'wasender';

  if (isAuthenticated && isReady) {
    indicator.classList.add('connected');
    text.textContent = status.sessionName || status.businessNumber || 'Connected';
  } else if (status.status === 'local_mode' || status.localMode) {
    indicator.classList.add('connecting');
    text.textContent = 'Local Mode';
  } else if (isAuthenticated && !isReady) {
    indicator.classList.add('connecting');
    text.textContent = 'Initializing…';
  } else if (status.qrCode || status.status === 'qr' || status.status === 'need_scan') {
    indicator.classList.add('connecting');
    text.textContent = 'QR scan needed';
  } else if (status.status === 'disconnected' || status.status === 'service_unavailable') {
    indicator.classList.add('error');
    text.textContent = status.status === 'service_unavailable' ? 'Service offline' : 'Disconnected';
  } else {
    indicator.classList.add('connecting');
    text.textContent = status.message || `Waiting (${architecture})…`;
  }
}

function showSessionControls() {
  const modal = document.getElementById('session-controls-modal');
  if (modal) {
    modal.classList.add('open');
    loadSessionStatus();
    loadSessionMetrics();
  }
}

function closeSessionControls() {
  const modal = document.getElementById('session-controls-modal');
  if (modal) {
    modal.classList.remove('open');
  }
}

async function loadSessionStatus() {
  const display = document.getElementById('session-status-display');
  if (!display) return;

  try {
    const response = await fetch('/api/wasender/session-status', { credentials: 'same-origin' });
    const data = await response.json();

    if (data.success) {
      const info = data.sessionInfo || {};
      const status = data.status || {};
      const health = data.health || {};

      display.textContent = [
        'Session Information',
        `Session ID: ${info.sessionId || 'Not available'}`,
        `Session Name: ${info.sessionName || 'Default'}`,
        `Created: ${info.createdAt ? new Date(info.createdAt).toLocaleString() : 'Unknown'}`,
        `Last Connection: ${info.lastSuccessfulConnection ? new Date(info.lastSuccessfulConnection).toLocaleString() : 'Never'}`,
        '',
        'Status',
        `Status: ${status.status || 'unknown'}`,
        `Connected: ${status.connected ? 'Yes' : 'No'}`,
        `Needs QR: ${status.needsQR ? 'Yes' : 'No'}`,
        `Message: ${status.message || 'No message'}`,
        '',
        'Health',
        `Health Score: ${health.healthScore ?? 'N/A'}`,
        `Uptime: ${health.uptime ? Math.floor(health.uptime / 1000 / 60) + ' minutes' : 'N/A'}`,
        `Reconnect Attempts: ${info.reconnectAttempts || 0}`,
        `Connection Failures: ${info.connectionFailures || 0}`
      ].join('\n');
    } else {
      display.textContent = `Error: ${data.error || 'Failed to load session status'}`;
    }
  } catch (error) {
    display.textContent = `Error: ${error.message}`;
  }
}

async function refreshSessionStatus() {
  await loadSessionStatus();
  await checkWhatsAppStatus();
}

async function loadSessionMetrics() {
  const display = document.getElementById('session-metrics-display');
  if (!display) return;

  try {
    const response = await fetch('/api/wasender/metrics', { credentials: 'same-origin' });
    const data = await response.json();

    if (data.success) {
      const metrics = data.metrics || {};
      const session = metrics.session || {};
      const db = metrics.database || {};

      display.textContent = [
        'Session Metrics',
        `Status: ${session.status || 'unknown'}`,
        `Uptime: ${session.uptime ? Math.floor(session.uptime / 1000 / 60) + ' minutes' : 'N/A'}`,
        `Reconnect Attempts: ${session.reconnectAttempts || 0}`,
        `Connection Failures: ${session.connectionFailures || 0}`,
        `Monitoring: ${session.isMonitoring ? 'Active' : 'Inactive'}`,
        '',
        'Database Metrics',
        `Total Groups: ${db.totalGroups ?? 0}`,
        `Total Messages: ${db.totalMessages ?? 0}`,
        `Active Groups (24h): ${db.activeGroups ?? 0}`,
        '',
        'Webhook Metrics',
        typeof metrics.webhook === 'object' && metrics.webhook.message
          ? metrics.webhook.message
          : 'Webhook metrics available'
      ].join('\n');
    } else {
      display.textContent = `Error: ${data.error || 'Failed to load metrics'}`;
    }
  } catch (error) {
    display.textContent = `Error: ${error.message}`;
  }
}

async function reconnectSession() {
  if (!confirm('Reconnect the WhatsApp session?')) return;
  try {
    const response = await fetch('/api/wasender/reconnect', { method: 'POST', credentials: 'same-origin' });
    const data = await response.json();
    if (data.success) {
      notify('Reconnection initiated successfully.', 'success');
      await refreshSessionStatus();
    } else {
      notify('Reconnection failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    notify('Reconnection failed: ' + error.message, 'error');
  }
}

async function disconnectSession() {
  if (!confirm('Are you sure you want to disconnect the WhatsApp session? You will need to scan the QR code again.')) return;
  try {
    const response = await fetch('/api/wasender/disconnect', { method: 'POST', credentials: 'same-origin' });
    const data = await response.json();
    if (data.success) {
      notify('Session disconnected successfully.', 'success');
      await refreshSessionStatus();
    } else {
      notify('Disconnect failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    notify('Disconnect failed: ' + error.message, 'error');
  }
}

async function forceLogout() {
  if (!confirm('Force logout will disconnect the session. Continue?')) return;
  try {
    const response = await fetch('/api/whatsapp/force-logout', { method: 'POST', credentials: 'same-origin' });
    const data = await response.json();
    if (data.success) {
      notify('Session logged out successfully.', 'success');
      await refreshSessionStatus();
    } else {
      notify('Force logout failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    notify('Force logout failed: ' + error.message, 'error');
  }
}

async function testWebhook() {
  try {
    const response = await fetch('/webhook/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({
        event: 'test',
        data: { message: 'Test webhook from dashboard' }
      })
    });
    const data = await response.json();
    if (data.success) {
      notify('Test webhook sent successfully.', 'success');
    } else {
      notify('Test webhook failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    notify('Test webhook failed: ' + error.message, 'error');
  }
}

async function exportSessionData() {
  try {
    const [statusResponse, metricsResponse] = await Promise.all([
      fetch('/api/wasender/session-status', { credentials: 'same-origin' }),
      fetch('/api/wasender/metrics', { credentials: 'same-origin' })
    ]);
    const statusData = await statusResponse.json();
    const metricsData = await metricsResponse.json();

    const exportData = {
      timestamp: new Date().toISOString(),
      sessionStatus: statusData,
      sessionMetrics: metricsData
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `session-data-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    notify('Session data exported.', 'success');
  } catch (error) {
    notify('Export failed: ' + error.message, 'error');
  }
}

async function clearSessionData() {
  if (!confirm('This will clear local session cache. Continue?')) return;
  notify('Local session cache clearing is not enabled on the server.', 'warning');
}

async function sendTestAlert() {
  try {
    const response = await fetch('/api/alerts/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({
        priority: 'high',
        message: 'Test alert from WA Capture Console: WaSender disconnect alert pipeline is active.'
      })
    });
    const data = await response.json();
    if (data.success) {
      notify('Test alert sent to AlertOps group.', 'success');
    } else {
      notify('Test alert failed: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    notify('Test alert failed: ' + error.message, 'error');
  }
}

window.addEventListener('click', (event) => {
  const modal = document.getElementById('session-controls-modal');
  if (event.target === modal) {
    closeSessionControls();
  }
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    closeSessionControls();
    closeDocumentModal();
  }
});

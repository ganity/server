'use strict';

const constants = require('../../Common/sources/constants');
const writeMessages = new Set(['getLock', 'isSaveLock', 'saveChanges', 'unLockDocument', 'unSaveLock', 'forceSaveStart']);
const writeRpcMessages = new Set(['sendForm', 'saveRelativeFromChanges', 'wopi_RenameFile', 'wopi_RefreshFile', 'deckwiseTeachingTts']);
const guardedMessages = new Set([...writeMessages, 'openDocument', 'rpc']);
const managedClientId = /^tenant-[1-9][0-9]{0,18}-user-[1-9][0-9]{0,18}-client-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;

function isWriteMessage(data, user) {
  return writeMessages.has(data.type) ||
    (data.type === 'rpc' && writeRpcMessages.has(data.data?.type)) ||
    !user.view;
}

function isManagedClientUserId(userId) {
  return managedClientId.test(userId || '');
}

function editorAccessDisconnectReason(access) {
  if (access === 'denied') return {code: constants.ACCESS_DENIED_CODE, description: constants.ACCESS_DENIED_REASON};
  if (access === 'closed') return {code: constants.SESSION_ABSOLUTE_CODE, description: constants.SESSION_ABSOLUTE_REASON};
  return {code: constants.RECONNECT_FAILED_CODE, description: constants.RECONNECT_FAILED};
}

// Only background checks have a grace period. Opening and editing still require a positive decision.
function startEditorAccessTimer(conn, check, close) {
  let checking = false;
  let failures = 0;
  return setInterval(async () => {
    if (!conn.connected || checking) return;
    checking = true;
    try {
      const access = await check(conn.docId, conn.user.idOriginal, !conn.user.view);
      if (access === 'allowed') {
        failures = 0;
      } else if (access !== 'unavailable' || ++failures > 3) {
        close(access);
      }
    } finally {
      checking = false;
    }
  }, 60_000);
}

function createEditorAccess(endpoint, secret, request = fetch) {
  if (!endpoint && !secret) return null;
  if (!endpoint || !secret) throw new Error('Incomplete DeckWise editor access configuration');
  const url = new URL(endpoint);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))) {
    throw new Error('DeckWise editor access requires HTTPS or loopback HTTP');
  }
  if (url.username || url.password || url.search || url.hash || !secret || Buffer.byteLength(secret) < 32 || /[\r\n]/u.test(secret)) {
    throw new Error('Invalid DeckWise editor access configuration');
  }
  const check = async (documentKey, docsUserId, edit) => {
    const target = new URL(url);
    target.search = new URLSearchParams({documentKey, docsUserId, edit});
    try {
      const response = await request(target, {
        method: 'POST',
        headers: {'X-DeckWise-Docs-Access': secret},
        redirect: 'error',
        signal: AbortSignal.timeout(30_000)
      });
      try { await response.body?.cancel(); } catch { /* The access decision depends on the response status only. */ }
      if (response.status === 204) return 'allowed';
      if (response.status === 403) return 'denied';
      if (response.status === 410) return 'closed';
    } catch {
      // The caller distinguishes a revoked mount from an unavailable Platform.
    }
    return 'unavailable';
  };
  check.teaching = async (documentKey, docsUserId, assetId) => {
    if (assetId !== undefined && (typeof assetId !== 'string' || !/^[a-f0-9-]{36}$/u.test(assetId)))
      return {code: 46600, message: 'TEACHING_INVALID_REQUEST'};
    const target = new URL('editor-teaching', url);
    target.search = new URLSearchParams({documentKey, docsUserId, ...(assetId === undefined ? {} : {assetId})});
    const response = await request(target, {
      method: 'POST',
      headers: {'X-DeckWise-Docs-Access': secret},
      redirect: 'error',
      signal: AbortSignal.timeout(30000)
    });
    if (!response.ok) {
      await response.body?.cancel();
      return {code: 46606, message: 'ONLINE_TEACHING_UNAVAILABLE'};
    }
    return response.json();
  };
  check.tts = async (documentKey, docsUserId, command) => {
    if (!command || !['models', 'quote', 'submit'].includes(command.operation))
      return {code: 46001, message: 'INVALID_REQUEST'};
    const body = JSON.stringify(command);
    if (Buffer.byteLength(body) > 32768) return {code: 46001, message: 'INVALID_REQUEST'};
    const target = new URL('editor-tts', url);
    target.search = new URLSearchParams({documentKey, docsUserId});
    const response = await request(target, {
      method: 'POST',
      headers: {'X-DeckWise-Docs-Access': secret, 'Content-Type': 'application/json'},
      redirect: 'error',
      signal: AbortSignal.timeout(185000),
      body
    });
    if (!response.ok) {
      try { await response.body?.cancel(); } catch { /* The status already determines the outcome. */ }
      if (response.status >= 500 && command.operation === 'submit') {
        return {code: 46016, message: 'UPSTREAM_OUTCOME_UNKNOWN'};
      }
      return {code: 46000, message: response.status === 403 ? 'AUTH_REQUIRED' : 'ONLINE_TTS_UNAVAILABLE'};
    }
    return response.json();
  };
  return check;
}

module.exports = {createEditorAccess, editorAccessDisconnectReason, guardedMessages, isManagedClientUserId, isWriteMessage, startEditorAccessTimer};

'use strict';

const {describe, it, expect, jest: jestApi, afterEach} = require('@jest/globals');
const {
  createEditorAccess, editorAccessDisconnectReason, guardedMessages, isManagedClientUserId, isWriteMessage, startEditorAccessTimer
} = require('../../DocService/sources/deckwiseEditorAccess');

describe('DeckWise registered editor access', () => {
  const secret = 'a-local-test-secret-with-more-than-thirty-two-bytes';
  const identity = ['courseware-key', 'tenant-1-user-2-client-11111111-1111-4111-8111-111111111111', true];

  it('requires a trusted endpoint and strong shared secret', () => {
    for (const [url, key] of [
      ['http://docs.example/access', secret],
      ['http://127.0.0.1/access', 'short'],
      ['https://docs.example/access?redirect=unsafe', secret],
      ['https://user:pass@docs.example/access', secret],
      ['https://docs.example/access', secret + '\nInjected: true'],
    ]) expect(() => createEditorAccess(url, key)).toThrow();
    expect(createEditorAccess(undefined, undefined)).toBeNull();
    expect(isManagedClientUserId(identity[1])).toBe(true);
    expect(isManagedClientUserId('ordinary-user-id')).toBe(false);
  });

  it('allows the exact registered request, denies revoked mounts and fails closed on outages', async () => {
    const calls = [];
    const access = createEditorAccess('https://platform.example/courseware/document-server/editor-access', secret,
      async (url, options) => {
        calls.push({url, options});
        return {status: calls.length === 1 ? 204 : calls.length === 2 ? 403 : 503, body: null};
      });
    expect(await access(...identity)).toBe('allowed');
    expect(await access(...identity)).toBe('denied');
    expect(await access(...identity)).toBe('unavailable');
    expect(calls[0].url.searchParams.get('documentKey')).toBe(identity[0]);
    expect(calls[0].url.searchParams.get('docsUserId')).toBe(identity[1]);
    expect(calls[0].options.headers['X-DeckWise-Docs-Access']).toBe(secret);
    expect(calls[0].options.redirect).toBe('error');
  });

  afterEach(() => {
    jestApi.restoreAllMocks();
    jestApi.useRealTimers();
  });

  it('gives the access request 30 seconds and treats a timeout as unavailable', async () => {
    const timeout = jestApi.spyOn(AbortSignal, 'timeout');
    const check = createEditorAccess('https://platform.example/editor-access', secret, async () => {
      throw new Error('timeout');
    });
    expect(await check(...identity)).toBe('unavailable');
    expect(timeout).toHaveBeenCalledWith(30_000);
  });

  function watch(statuses) {
    jestApi.useFakeTimers();
    const request = jestApi.fn(async () => ({status: statuses.shift()}));
    const check = createEditorAccess('https://platform.example/editor-access', secret, request);
    const conn = {connected: true, docId: identity[0], user: {idOriginal: identity[1], view: false}};
    const close = jestApi.fn();
    startEditorAccessTimer(conn, check, close);
    return {request, close};
  }

  it('checks once a minute and allows three consecutive outages per successful check', async () => {
    const {request, close} = watch([503, 502, 401, 204, 503, 503, 503, 503]);
    await jestApi.advanceTimersByTimeAsync(59_999);
    expect(request).not.toHaveBeenCalled();
    await jestApi.advanceTimersByTimeAsync(1);
    expect(request).toHaveBeenCalledTimes(1);
    await jestApi.advanceTimersByTimeAsync(6 * 60_000);
    expect(close).not.toHaveBeenCalled();
    await jestApi.advanceTimersByTimeAsync(60_000);
    expect(close).toHaveBeenCalledWith('unavailable');
    expect(editorAccessDisconnectReason('unavailable').code).toBe(4012);
  });

  it.each([[403, 'denied', 4004], [410, 'closed', 4003]])(
    'closes immediately on HTTP %i with the correct editor warning', async (status, access, code) => {
      const {close} = watch([status]);
      await jestApi.advanceTimersByTimeAsync(60_000);
      expect(close).toHaveBeenCalledWith(access);
      expect(editorAccessDisconnectReason(access).code).toBe(code);
    }
  );

  it('keeps every protocol path that can expose or change a document behind admission', () => {
    for (const type of ['openDocument', 'getLock', 'isSaveLock', 'saveChanges', 'unLockDocument', 'unSaveLock', 'forceSaveStart', 'rpc']) {
      expect(guardedMessages.has(type)).toBe(true);
    }
    expect(isWriteMessage({type: 'openDocument'}, {view: true})).toBe(false);
    expect(isWriteMessage({type: 'saveChanges'}, {view: true})).toBe(true);
    expect(isWriteMessage({type: 'unSaveLock'}, {view: true})).toBe(true);
    for (const type of ['sendForm', 'saveRelativeFromChanges', 'wopi_RenameFile', 'wopi_RefreshFile']) {
      expect(isWriteMessage({type: 'rpc', data: {type}}, {view: true})).toBe(true);
    }
    expect(isWriteMessage({type: 'rpc', data: {type: 'pathurls'}}, {view: true})).toBe(false);
  });
});

'use strict';

const {describe, it, expect} = require('@jest/globals');
const {createEditorAccess, guardedMessages, isManagedClientUserId, isWriteMessage} = require('../../DocService/sources/deckwiseEditorAccess');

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

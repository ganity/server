'use strict';

const {createHash} = require('node:crypto');

const maxBytes = 1024 ** 3;

function createDeckWiseArchive(accessUrl, secret, request = fetch) {
  if (!accessUrl || !secret) return null;
  const access = new URL(accessUrl);
  const grantUrl = new URL('archive-grant', access);
  const callback = new URL('callback', access);
  return async (uri, status, key, streamFactory) => {
    if (uri !== callback.href || (status !== 2 && status !== 6)) return null;

    const source = await streamFactory();
    const size = source.contentLength;
    if (!Number.isSafeInteger(size) || size < 1 || size > maxBytes) {
      source.readStream.destroy();
      throw new Error('DeckWise saved PPTX exceeds the archive size limit');
    }
    const sha256 = createHash('sha256');
    const md5 = createHash('md5');
    let bytes = 0;
    for await (const chunk of source.readStream) {
      bytes += chunk.length;
      if (bytes > size) throw new Error('DeckWise saved PPTX changed during hashing');
      sha256.update(chunk);
      md5.update(chunk);
    }
    if (bytes !== size) throw new Error('DeckWise saved PPTX is incomplete');
    const hash = sha256.digest('hex');
    const checksum = md5.digest('base64');
    const grant = async () => {
      const response = await request(grantUrl, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(35_000),
        headers: {'Content-Type': 'application/json', 'X-DeckWise-Docs-Access': secret},
        body: JSON.stringify({key, status, sha256: hash, md5: checksum, size})
      });
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error('DeckWise save archive grant unavailable');
      }
      return response.json();
    };
    const target = await grant();
    if (target.url !== null) {
      const url = new URL(target.url);
      if (url.protocol !== 'https:' || url.username || url.password || url.hash ||
          !/^[a-z0-9-]+\.oss-[a-z0-9-]+\.aliyuncs\.com$/u.test(url.hostname)) {
        throw new Error('Invalid DeckWise archive destination');
      }
      const headers = new Headers(target.headers);
      if (headers.get('content-md5') !== checksum || headers.get('x-oss-meta-source-sha256') !== hash ||
          headers.get('x-oss-forbid-overwrite') !== 'true') {
        throw new Error('Invalid DeckWise archive checksum or overwrite grant');
      }
      headers.delete('host');
      headers.set('content-length', String(size));
      const body = await streamFactory();
      try {
        if (body.contentLength !== size) throw new Error('DeckWise saved PPTX changed before upload');
        const uploaded = await request(url, {method: 'PUT', headers, body: body.readStream, duplex: 'half', redirect: 'error',
          signal: AbortSignal.timeout(600_000)});
        await uploaded.body?.cancel();
        // A concurrent save with the same digest may already have completed this immutable object.
        if (!uploaded.ok && (uploaded.status !== 409 || (await grant()).url !== null)) {
          throw new Error('DeckWise saved PPTX archive upload failed');
        }
      } finally {
        body.readStream.destroy();
      }
    }
    return {deckwiseArchiveSha256: hash, deckwiseArchiveSize: size};
  };
}

module.exports = {createDeckWiseArchive};

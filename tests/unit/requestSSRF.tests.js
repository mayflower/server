const GOOD_HOST = '127.0.0.1';
const BAD_HOST = '127.0.0.2';

const GOOD_PORT = 4668;
const GOOD_PORT_REDIRECT = 4667;
const BAD_PORT = 4669;

process.env['NODE_CONFIG'] = JSON.stringify({
  services: {
    CoAuthoring: {
      'request-filtering-agent': {
        allowPrivateIPAddress: false,
        allowMetaIPAddress: false,
        allowIPAddressList: [GOOD_HOST]
      }
    }
  }
});

// Required modules
const {describe, expect, beforeAll, afterAll, it} = require('@jest/globals');
const http = require('http');
const {once} = require('node:events');

const operationContext = require('../../Common/sources/operationContext');
const utils = require('../../Common/sources/utils');

// Common test parameters
const commonTestParams = {
  uri: `http://${GOOD_HOST}:${GOOD_PORT}`,
  timeout: 5000,
  limit: 1024 * 1024, // 1MB
  authorization: 'Bearer token123',
  filterPrivate: true,
  headers: {Accept: 'application/json'}
};
const ctx = operationContext.global;

describe('Server-Side Request Forgery (SSRF)', () => {
  let goodServer, goodServerRedirect, badServer;
  let goodConnections = 0;
  let badConnections = 0;

  beforeAll(async () => {
    goodServer = http
      .createServer((req, res) => {
        res.write('good');
        res.end();
      })
      .listen(GOOD_PORT, GOOD_HOST);
    goodServer.on('connection', () => goodConnections++);

    goodServerRedirect = http
      .createServer((req, res) => {
        console.log(`Received request for: ${req.url}`);

        // Set redirect status code (301 for permanent redirect, 302 for temporary)
        res.statusCode = 302;

        // Set the Location header to the redirect destination
        res.setHeader('Location', `http://${BAD_HOST}:${BAD_PORT}`);

        // You can add other headers if needed
        res.setHeader('Content-Type', 'text/plain');

        // Send a brief message in the body (optional)
        res.end(`Redirecting to http://${BAD_HOST}:${BAD_PORT}`);
      })
      .listen(GOOD_PORT_REDIRECT, GOOD_HOST);

    badServer = http
      .createServer((req, res) => {
        res.write('bad');
        res.end();
      })
      .listen(BAD_PORT, BAD_HOST);
    badServer.on('connection', () => badConnections++);
    await Promise.all([once(goodServer, 'listening'), once(goodServerRedirect, 'listening'), once(badServer, 'listening')]);
  });

  afterAll(() => {
    goodServer.close();
    goodServerRedirect.close();
    badServer.close();
  });

  it('should fetch', async () => {
    const result = await utils.downloadUrlPromise(
      ctx,
      `http://${GOOD_HOST}:${GOOD_PORT}`,
      commonTestParams.timeout,
      commonTestParams.limit,
      null,
      false,
      null
    );

    expect(result.body.toString()).toBe('good');
  });

  it('should not fetch: denied ip', async () => {
    await expect(
      utils.downloadUrlPromise(ctx, `http://${BAD_HOST}:${BAD_PORT}`, commonTestParams.timeout, commonTestParams.limit, null, false, null)
    ).rejects.toThrow();
    expect(badConnections).toBe(0);
  });

  it('should not fetch: redirect to denied ip', async () => {
    await expect(
      utils.downloadUrlPromise(ctx, `http://${GOOD_HOST}:${GOOD_PORT_REDIRECT}`, commonTestParams.timeout, commonTestParams.limit, null, false, null)
    ).rejects.toThrow();
    expect(badConnections).toBe(0);
  });

  it('does not use a trusted origin for unsigned images or follow its redirects for signed requests', async () => {
    const url = `http://${GOOD_HOST}:${GOOD_PORT_REDIRECT}/fixture`;
    const trustedCtx = {
      getCfg(key, fallback) {
        return key === 'externalRequest.directIfIn' ? {allowList: [url], jwtToken: false} : ctx.getCfg(key, fallback);
      },
      logger: ctx.logger
    };

    await expect(utils.downloadImagePromise(trustedCtx, url, commonTestParams.timeout, commonTestParams.limit, null, false)).rejects.toThrow(
      /not allowed/
    );
    await expect(utils.downloadImagePromise(trustedCtx, url, commonTestParams.timeout, commonTestParams.limit, null, true)).rejects.toThrow(
      /302/
    );
    expect(badConnections).toBe(0);
  });

  it('checks private image addresses before opening a socket', async () => {
    const previousConnections = goodConnections;

    await expect(
      utils.downloadImagePromise(ctx, commonTestParams.uri, commonTestParams.timeout, commonTestParams.limit, null, false)
    ).rejects.toThrow(/not allowed/);
    expect(goodConnections).toBe(previousConnections);
  });
});

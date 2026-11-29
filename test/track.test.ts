import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { trackerFromEnv, umamiTracker } from '../src/api/track.ts';

test('tracker posts an Umami event and never throws', async () => {
  const got: any[] = [];
  const srv = createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => (got.push({ url: req.url, ua: req.headers['user-agent'], body: JSON.parse(b) }), res.end('{}')));
  }).listen(0);
  await once(srv, 'listening');
  const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
  umamiTracker({ url, websiteId: 'w1' })('purchase', { product: 'report', revenue: 41.18, currency: 'EUR' });
  for (let i = 0; i < 50 && !got.length; i++) await new Promise((r) => setTimeout(r, 20));
  srv.close();
  assert.equal(got[0].url, '/api/send');
  assert.match(got[0].ua, /^Mozilla\/5\.0/);
  assert.deepEqual(got[0].body, { type: 'event', payload: { website: 'w1', hostname: 'scan.m-ko.de', url: '/', name: 'purchase', data: { product: 'report', revenue: 41.18, currency: 'EUR' } } });

  let err: unknown;
  umamiTracker({ url: 'http://127.0.0.1:1', websiteId: 'w1', onError: (e) => (err = e) })('scan');
  for (let i = 0; i < 100 && !err; i++) await new Promise((r) => setTimeout(r, 20));
  assert.ok(err, 'unreachable Umami is reported, not thrown');
});

test('tracker is off without configuration', () => {
  assert.equal(trackerFromEnv({}), undefined);
  assert.equal(trackerFromEnv({ UMAMI_URL: 'http://umami:3000' }), undefined);
  assert.equal(typeof trackerFromEnv({ UMAMI_URL: 'http://umami:3000', UMAMI_WEBSITE_ID: 'w1' }), 'function');
});

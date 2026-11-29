import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registrableDomain } from '../src/modules/psl.ts';
import { sameSite } from '../src/modules/util.ts';

test('registrableDomain: ICANN and private suffixes, wildcards and exceptions', () => {
  assert.equal(registrableDomain('app.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('www.m-ko.de.'), 'm-ko.de');
  assert.equal(registrableDomain('shop.loja.com.br'), 'loja.com.br');
  assert.equal(registrableDomain('a.b.vercel.app'), 'b.vercel.app');
  assert.equal(registrableDomain('x.kawasaki.jp'), 'x.kawasaki.jp', '*.kawasaki.jp makes it a suffix');
  assert.equal(registrableDomain('www.city.kawasaki.jp'), 'city.kawasaki.jp', '!city.kawasaki.jp');
  assert.equal(registrableDomain('localhost'), 'localhost');
  assert.equal(registrableDomain('a.b.unknowntld'), 'b.unknowntld');
});

test('sameSite: platform subdomains of different owners are different sites', () => {
  assert.ok(sameSite('app.example.com', 'cdn.example.com'));
  assert.ok(!sameSite('alice.vercel.app', 'bob.vercel.app'));
  assert.ok(!sameSite('a.github.io', 'b.github.io'));
  assert.ok(sameSite('X.Example.com', 'x.example.com'));
});

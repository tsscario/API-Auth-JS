import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Headers } from '../src/headers.js';

describe('Headers', () => {
  describe('canonicalString', () => {
    it('constructs canonical string from plain request', () => {
      const request = {
        method: 'GET',
        url: 'https://google.com',
        headers: {
          'Content-Type': 'text/html',
          'X-Authorization-Content-SHA256': '12345',
          Date: 'Mon, 23 Jan 1984 03:29:56 GMT',
        },
      };

      const headers = new Headers(request);
      assert.equal(
        headers.canonicalString(),
        'GET,text/html,12345,/,Mon, 23 Jan 1984 03:29:56 GMT'
      );
    });

    it('uses override http method when provided', () => {
      const request = {
        method: 'GET',
        url: '/foo',
        headers: {
          'Content-Type': 'text/html',
          'X-Authorization-Content-SHA256': '12345',
          Date: 'Mon, 23 Jan 1984 03:29:56 GMT',
        },
      };

      const headers = new Headers(request);
      assert.equal(
        headers.canonicalString('put'),
        'PUT,text/html,12345,/foo,Mon, 23 Jan 1984 03:29:56 GMT'
      );
    });

    it('uses original URI when present', () => {
      const request = {
        method: 'GET',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'X-Original-URI': '/api/resource.xml?foo=bar&bar=foo',
          'Content-Type': 'text/html',
          'X-Authorization-Content-SHA256': '12345',
          Date: 'Mon, 23 Jan 1984 03:29:56 GMT',
        },
      };

      const headers = new Headers(request);
      assert.equal(
        headers.canonicalString(),
        'GET,text/html,12345,/api/resource.xml?foo=bar&bar=foo,Mon, 23 Jan 1984 03:29:56 GMT'
      );
    });

    it('appends headers to sign', () => {
      const request = {
        method: 'GET',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'Content-Type': 'text/html',
          'X-Authorization-Content-SHA256': '12345',
          'X-Forwarded-For': '192.168.1.1',
          Date: 'Mon, 23 Jan 1984 03:29:56 GMT',
        },
      };

      const headers = new Headers(request);
      assert.equal(
        headers.canonicalString(null, ['X-FORWARDED-FOR']),
        'GET,text/html,12345,/resource.xml?foo=bar&bar=foo,Mon, 23 Jan 1984 03:29:56 GMT,192.168.1.1'
      );
    });
  });
});

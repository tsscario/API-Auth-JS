import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { ApiAuth } from '../src/api-auth.js';
import { Headers } from '../src/headers.js';
import { InvalidRequestDigest } from '../src/errors.js';
import { b64Encode, httpDate } from '../src/helpers.js';

function hmac(secretKey, request, canonicalString = null, digest = 'sha1') {
  const cs = canonicalString ?? new Headers(request).canonicalString();
  return b64Encode(createHmac(digest, secretKey).update(cs).digest());
}

describe('ApiAuth', () => {
  describe('generateSecretKey', () => {
    it('generates secret keys', () => {
      ApiAuth.generateSecretKey();
    });

    it('generates secret keys that are 88 characters', () => {
      assert.equal(ApiAuth.generateSecretKey().length, 88);
    });

    it('generates keys with sufficient hamming distance', () => {
      const key1 = ApiAuth.generateSecretKey();
      const key2 = ApiAuth.generateSecretKey();
      let distance = 0;
      for (let i = 0; i < key1.length; i++) {
        if (key1[i] !== key2[i]) distance++;
      }
      assert.ok(distance > 65);
    });
  });

  describe('sign', () => {
    it('returns the same request object', () => {
      const request = { method: 'GET', url: 'https://google.com', headers: {} };
      assert.equal(ApiAuth.sign(request, 'abc', '123'), request);
    });

    it('calculates hmac signature as expected', () => {
      const request = { method: 'GET', url: 'https://google.com', headers: {} };
      ApiAuth.sign(request, '1044', '123');
      const signature = hmac('123', request);
      assert.equal(request.headers.Authorization, `APIAuth 1044:${signature}`);
    });

    it('supports sha256 digest', () => {
      const request = {
        method: 'PUT',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'Content-Type': 'text/plain',
          Date: httpDate(),
        },
        body: '',
      };

      ApiAuth.sign(request, '1044', '123', { digest: 'sha256' });
      const canonicalString = new Headers(request).canonicalString();
      const signature = hmac('123', request, canonicalString, 'sha256');
      assert.equal(request.headers.Authorization, `APIAuth-HMAC-SHA256 1044:${signature}`);
    });
  });

  describe('authentic', () => {
    function buildSignedRequest() {
      const request = {
        method: 'PUT',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'Content-Type': 'text/plain',
          'X-Authorization-Content-SHA256': '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
          Date: httpDate(),
        },
        body: '',
      };

      const signature = hmac('123', request);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      return request;
    }

    it('validates matching signature', () => {
      const request = buildSignedRequest();
      assert.equal(ApiAuth.authentic(request, '123'), true);
    });

    it('fails non-matching signature', () => {
      const request = buildSignedRequest();
      assert.equal(ApiAuth.authentic(request, '456'), false);
    });

    it('fails non-matching content hash', () => {
      const request = buildSignedRequest();
      request.headers['X-Authorization-Content-SHA256'] = '12345';
      assert.equal(ApiAuth.authentic(request, '123'), false);
    });

    it('fails expired requests', () => {
      const request = buildSignedRequest();
      const expired = new Date(Date.now() - 16 * 60 * 1000);
      request.headers.Date = httpDate(expired);
      const signature = hmac('123', request);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      assert.equal(ApiAuth.authentic(request, '123'), false);
    });

    it('fails far future requests', () => {
      const request = buildSignedRequest();
      const future = new Date(Date.now() + 16 * 60 * 1000);
      request.headers.Date = httpDate(future);
      const signature = hmac('123', request);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      assert.equal(ApiAuth.authentic(request, '123'), false);
    });

    it('fails invalid date', () => {
      const request = buildSignedRequest();
      request.headers.Date = '٢٠١٤-٠٩-٠٨ ١٦:٣١:١٤ +٠٣٠٠';
      const signature = hmac('123', request);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      assert.equal(ApiAuth.authentic(request, '123'), false);
    });

    it('respects custom clock skew', () => {
      const request = buildSignedRequest();
      const past = new Date(Date.now() - 90 * 1000);
      request.headers.Date = httpDate(past);
      const signature = hmac('123', request);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      assert.equal(ApiAuth.authentic(request, '123', { clockSkew: 60 }), false);
    });

    it('validates with headers_to_sign', () => {
      const request = buildSignedRequest();
      request.headers['X-Forwarded-For'] = '192.168.1.1';
      const canonicalString = new Headers(request).canonicalString(null, ['HTTP_X_FORWARDED_FOR']);
      const signature = hmac('123', request, canonicalString);
      request.headers.Authorization = `APIAuth 1044:${signature}`;
      assert.equal(
        ApiAuth.authentic(request, '123', { headersToSign: ['HTTP_X_FORWARDED_FOR'] }),
        true
      );
    });

    it('validates sha256 digest when matching', () => {
      const request = {
        method: 'PUT',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'Content-Type': 'text/plain',
          'X-Authorization-Content-SHA256': '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
          Date: httpDate(),
        },
        body: '',
      };

      const canonicalString = new Headers(request).canonicalString();
      const signature = hmac('123', request, canonicalString, 'sha256');
      request.headers.Authorization = `APIAuth-HMAC-SHA256 1044:${signature}`;

      assert.equal(ApiAuth.authentic(request, '123', { digest: 'sha256' }), true);
    });

    it('raises InvalidRequestDigest on digest mismatch', () => {
      const request = {
        method: 'PUT',
        url: '/resource.xml?foo=bar&bar=foo',
        headers: {
          'Content-Type': 'text/plain',
          'X-Authorization-Content-SHA256': '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
          Date: httpDate(),
        },
        body: '',
      };

      const canonicalString = new Headers(request).canonicalString();
      const signature = hmac('123', request, canonicalString, 'sha256');
      request.headers.Authorization = `APIAuth-HMAC-SHA256 1044:${signature}`;

      assert.throws(
        () => ApiAuth.authentic(request, '123', { digest: 'sha512' }),
        InvalidRequestDigest
      );
    });
  });

  describe('accessId', () => {
    it('parses access id from Authorization header', () => {
      const request = {
        method: 'GET',
        url: 'https://google.com',
        headers: { Authorization: 'APIAuth 1044:aGVsbG8gd29ybGQ=' },
      };

      assert.equal(ApiAuth.accessId(request), '1044');
    });

    it('parses access id from prefixed Authorization header', () => {
      const request = {
        method: 'GET',
        url: 'https://google.com',
        headers: { Authorization: 'Corporate APIAuth 1044:aGVsbG8gd29ybGQ=' },
      };

      assert.equal(ApiAuth.accessId(request), '1044');
    });
  });
});

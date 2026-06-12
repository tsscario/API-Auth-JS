import { createHash, createHmac, randomBytes } from 'node:crypto';
import { InvalidRequestDigest } from './errors.js';
import { b64Encode, parseHttpDate } from './helpers.js';
import { Headers } from './headers.js';

const AUTH_HEADER_PATTERN = /APIAuth(?:-HMAC-(MD5|SHA(?:1|224|256|384|512)?))? ([^:]+):(.+)$/;

export class ApiAuth {
  static sign(request, accessId, secretKey, options = {}) {
    const opts = {
      overrideHttpMethod: null,
      digest: 'sha1',
      ...options,
    };

    const headers = new Headers(request);
    headers.calculateHash();
    headers.setDate();
    return headers.signHeader(ApiAuth.#authHeader(headers, accessId, secretKey, opts));
  }

  static async signAsync(request, accessId, secretKey, options = {}) {
    const opts = {
      overrideHttpMethod: null,
      digest: 'sha1',
      ...options,
    };

    const headers = new Headers(request);
    await headers.calculateHashAsync();
    headers.setDate();
    return headers.signHeader(ApiAuth.#authHeader(headers, accessId, secretKey, opts));
  }

  static authentic(request, secretKey, options = {}) {
    if (secretKey == null) return false;

    const opts = {
      overrideHttpMethod: null,
      digest: null,
      clockSkew: 900,
      headersToSign: [],
      ...options,
    };

    const headers = new Headers(request);

    if (headers.contentHashMismatch()) return false;
    if (!ApiAuth.#signaturesMatch(headers, secretKey, opts)) return false;
    if (!ApiAuth.#requestWithinTimeWindow(headers, opts.clockSkew)) return false;

    return true;
  }

  static async authenticAsync(request, secretKey, options = {}) {
    if (secretKey == null) return false;

    const opts = {
      overrideHttpMethod: null,
      digest: null,
      clockSkew: 900,
      headersToSign: [],
      ...options,
    };

    const headers = new Headers(request);

    if (await headers.contentHashMismatchAsync()) return false;
    if (!ApiAuth.#signaturesMatch(headers, secretKey, opts)) return false;
    if (!ApiAuth.#requestWithinTimeWindow(headers, opts.clockSkew)) return false;

    return true;
  }

  static accessId(request) {
    const headers = new Headers(request);
    const matchData = ApiAuth.#parseAuthHeader(headers.authorizationHeader());
    return matchData ? matchData.accessId : null;
  }

  static generateSecretKey() {
    const random = randomBytes(512);
    const digest = createHash('sha512').update(random).digest();
    return b64Encode(digest);
  }

  static #requestWithinTimeWindow(headers, clockSkew) {
    try {
      const timestamp = parseHttpDate(headers.timestamp());
      const now = Date.now();
      const requestTime = timestamp.getTime();
      return requestTime > now - clockSkew * 1000 && requestTime < now + clockSkew * 1000;
    } catch {
      return false;
    }
  }

  static #signaturesMatch(headers, secretKey, options) {
    const matchData = ApiAuth.#parseAuthHeader(headers.authorizationHeader());
    if (!matchData) return false;

    const digest = matchData.digest ? matchData.digest.toUpperCase() : 'SHA1';

    if (options.digest != null && options.digest.toLowerCase() !== digest.toLowerCase()) {
      throw new InvalidRequestDigest();
    }

    const opts = {
      ...options,
      digest,
    };

    const headerSig = matchData.signature;
    const calculatedSig = ApiAuth.#hmacSignature(headers, secretKey, opts);

    return ApiAuth.#secureEquals(headerSig, calculatedSig, secretKey);
  }

  static #secureEquals(m1, m2, key) {
    return ApiAuth.#sha1Hmac(key, m1).equals(ApiAuth.#sha1Hmac(key, m2));
  }

  static #sha1Hmac(key, message) {
    return createHmac('sha1', key).update(message).digest();
  }

  static #hmacSignature(headers, secretKey, options) {
    const canonicalString = headers.canonicalString(
      options.overrideHttpMethod,
      options.headersToSign
    );
    const digestName = options.digest.toLowerCase();
    return b64Encode(createHmac(digestName, secretKey).update(canonicalString).digest());
  }

  static #authHeader(headers, accessId, secretKey, options) {
    const digest = options.digest.toLowerCase();
    const hmacString = digest === 'sha1' ? '' : `-HMAC-${digest.toUpperCase()}`;
    const signature = ApiAuth.#hmacSignature(headers, secretKey, options);
    return `APIAuth${hmacString} ${accessId}:${signature}`;
  }

  static #parseAuthHeader(authHeader) {
    if (!authHeader) return null;

    const match = AUTH_HEADER_PATTERN.exec(authHeader);
    if (!match) return null;

    return {
      digest: match[1] ?? null,
      accessId: match[2],
      signature: match[3],
    };
  }
}

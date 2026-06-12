import {
  capitalizeKeys,
  httpDate,
  sha256Base64Digest,
} from '../helpers.js';

export class ExpressRequest {
  constructor(request) {
    this.request = request;
    this.headers = this.buildHeaders();
  }

  buildHeaders() {
    const env = {};
    for (const [key, value] of Object.entries(this.request.headers ?? {})) {
      env[key.toUpperCase().replace(/-/g, '_')] = value;
      env[key] = value;
    }
    if (this.request.method) {
      env.REQUEST_METHOD = this.request.method.toUpperCase();
    }
    return capitalizeKeys(env);
  }

  setAuthHeader(header) {
    this.request.headers = this.request.headers ?? {};
    this.request.headers.authorization = header;
    this.headers = this.buildHeaders();
    return this.request;
  }

  async calculatedHash() {
    const body = await this.readBody();
    return sha256Base64Digest(body);
  }

  async readBody() {
    if (this.request.rawBody != null) {
      return typeof this.request.rawBody === 'string'
        ? this.request.rawBody
        : String(this.request.rawBody);
    }
    if (this.request.body != null) {
      if (typeof this.request.body === 'string') return this.request.body;
      if (Buffer.isBuffer(this.request.body)) return this.request.body;
      return JSON.stringify(this.request.body);
    }
    return '';
  }

  async populateContentHash() {
    if (!['POST', 'PUT'].includes(this.httpMethod())) return;

    this.request.headers = this.request.headers ?? {};
    this.request.headers['x-authorization-content-sha256'] = await this.calculatedHash();
    this.headers = this.buildHeaders();
  }

  async contentHashMismatch() {
    if (!['POST', 'PUT'].includes(this.httpMethod())) return false;
    return (await this.calculatedHash()) !== this.contentHash();
  }

  fetchHeaders() {
    return this.buildHeaders();
  }

  httpMethod() {
    return String(this.request.method ?? '').toUpperCase();
  }

  contentType() {
    return this.findHeader(['CONTENT-TYPE', 'CONTENT_TYPE', 'HTTP_CONTENT_TYPE']);
  }

  contentHash() {
    return this.findHeader([
      'HTTP_X_AUTHORIZATION_CONTENT_SHA256',
      'X_AUTHORIZATION_CONTENT_SHA256',
      'X-AUTHORIZATION-CONTENT-SHA256',
    ]);
  }

  originalUri() {
    return this.findHeader(['X_ORIGINAL_URI', 'HTTP_X_ORIGINAL_URI', 'X-ORIGINAL-URI']);
  }

  requestUri() {
    return this.request.originalUrl ?? this.request.url ?? '/';
  }

  setDate() {
    this.request.headers = this.request.headers ?? {};
    this.request.headers.date = httpDate();
    this.headers = this.buildHeaders();
  }

  timestamp() {
    return this.findHeader(['DATE', 'HTTP_DATE']);
  }

  authorizationHeader() {
    return this.findHeader(['AUTHORIZATION', 'HTTP_AUTHORIZATION']);
  }

  findHeader(keys) {
    for (const key of keys) {
      const value = this.headers[key];
      if (value != null) return value;
    }
    return undefined;
  }
}

import {
  capitalizeKeys,
  httpDate,
  sha256Base64Digest,
} from '../helpers.js';

export class FetchRequest {
  constructor(request) {
    this.request = request;
    this.headers = this.buildHeaders();
    this._bodyCache = null;
  }

  buildHeaders() {
    const headersObj = {};
    if (this.request.headers) {
      this.request.headers.forEach((value, key) => {
        headersObj[key] = value;
      });
    }
    return capitalizeKeys(headersObj);
  }

  setAuthHeader(header) {
    this.request.headers.set('Authorization', header);
    this.headers = this.buildHeaders();
    return this.request;
  }

  async calculatedHash() {
    const body = await this.readBody();
    return sha256Base64Digest(body);
  }

  async readBody() {
    if (this._bodyCache != null) return this._bodyCache;

    if (!this.request.body) {
      this._bodyCache = '';
      return this._bodyCache;
    }

    const cloned = this.request.clone();
    this._bodyCache = await cloned.text();
    return this._bodyCache;
  }

  async populateContentHash() {
    if (!['POST', 'PUT'].includes(this.httpMethod())) return;

    this.request.headers.set('X-Authorization-Content-SHA256', await this.calculatedHash());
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
    return String(this.request.method ?? 'GET').toUpperCase();
  }

  contentType() {
    return this.findHeader(['CONTENT-TYPE', 'CONTENT_TYPE', 'HTTP_CONTENT_TYPE']);
  }

  contentHash() {
    return this.findHeader([
      'X-AUTHORIZATION-CONTENT-SHA256',
      'HTTP_X_AUTHORIZATION_CONTENT_SHA256',
      'X_AUTHORIZATION_CONTENT_SHA256',
    ]);
  }

  originalUri() {
    return this.findHeader(['X-ORIGINAL-URI', 'X_ORIGINAL_URI', 'HTTP_X_ORIGINAL_URI']);
  }

  requestUri() {
    const url = new URL(this.request.url);
    const query = url.search ?? '';
    return `${url.pathname}${query}`;
  }

  setDate() {
    this.request.headers.set('Date', httpDate());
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

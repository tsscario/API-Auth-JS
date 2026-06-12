import {
  capitalizeKeys,
  httpDate,
  sha256Base64Digest,
} from '../helpers.js';

export class PlainRequest {
  constructor(request) {
    this.request = request;
    this.headers = capitalizeKeys(request.headers ?? {});
  }

  setAuthHeader(header) {
    this.request.headers = this.request.headers ?? {};
    this.request.headers.Authorization = header;
    this.headers = capitalizeKeys(this.request.headers);
    return this.request;
  }

  calculatedHash() {
    const body = this.request.body;
    if (body == null) return sha256Base64Digest('');
    if (Buffer.isBuffer(body)) return sha256Base64Digest(body);
    return sha256Base64Digest(String(body));
  }

  populateContentHash() {
    const method = this.httpMethod();
    if (!['POST', 'PUT'].includes(method)) return;

    this.request.headers = this.request.headers ?? {};
    this.request.headers['X-Authorization-Content-SHA256'] = this.calculatedHash();
    this.headers = capitalizeKeys(this.request.headers);
  }

  contentHashMismatch() {
    if (!['POST', 'PUT'].includes(this.httpMethod())) return false;
    return this.calculatedHash() !== this.contentHash();
  }

  fetchHeaders() {
    return capitalizeKeys(this.request.headers ?? {});
  }

  httpMethod() {
    return String(this.request.method ?? '').toUpperCase();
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
    return this.request.url ?? this.request.path ?? '/';
  }

  setDate() {
    this.request.headers = this.request.headers ?? {};
    this.request.headers.Date = httpDate();
    this.headers = capitalizeKeys(this.request.headers);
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

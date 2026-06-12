import { UnknownHTTPRequest } from './errors.js';
import { canonicalRequestUri, valuePresent } from './helpers.js';
import { AxiosRequest } from './request-drivers/axios.js';
import { ExpressRequest } from './request-drivers/express.js';
import { FetchRequest } from './request-drivers/fetch.js';
import { PlainRequest } from './request-drivers/plain.js';

const DRIVER_MAPPING = [
  { test: (req) => typeof Request !== 'undefined' && req instanceof Request, driver: FetchRequest },
  { test: (req) => req && typeof req.get === 'function' && typeof req.method === 'string' && req.headers, driver: ExpressRequest },
  { test: (req) => req && req.headers && (req.url !== undefined || req.data !== undefined) && req.method !== undefined, driver: AxiosRequest },
  { test: (req) => req && (req.method !== undefined || req.headers !== undefined), driver: PlainRequest },
];

export class Headers {
  constructor(request) {
    this.originalRequest = request;
    this.request = this.initializeRequestDriver(request);
  }

  initializeRequestDriver(request) {
    for (const { test, driver } of DRIVER_MAPPING) {
      if (test(request)) {
        return new driver(request);
      }
    }

    throw new UnknownHTTPRequest(`${request?.constructor?.name ?? typeof request} is not yet supported.`);
  }

  timestamp() {
    return this.request.timestamp();
  }

  canonicalString(overrideMethod = null, headersToSign = []) {
    const requestMethod = overrideMethod ?? this.request.httpMethod();

    if (!requestMethod) {
      throw new Error('unable to determine the http method from the request, please supply an override');
    }

    const headers = this.request.fetchHeaders();
    const uri = this.request.originalUri() ?? this.request.requestUri();

    const canonicalArray = [
      requestMethod.toUpperCase(),
      this.request.contentType() ?? '',
      this.request.contentHash() ?? '',
      canonicalRequestUri(uri),
      this.request.timestamp() ?? '',
    ];

    if (Array.isArray(headersToSign) && headersToSign.length > 0) {
      for (const headerName of headersToSign) {
        const headerValue = headers[headerName.toUpperCase()];
        if (valuePresent(headerValue)) {
          canonicalArray.push(headerValue);
        }
      }
    }

    return canonicalArray.join(',');
  }

  authorizationHeader() {
    return this.request.authorizationHeader();
  }

  setDate() {
    if (!this.request.timestamp()) {
      this.request.setDate();
    }
  }

  calculateHash() {
    if (!this.request.contentHash()) {
      return this.request.populateContentHash();
    }
    return undefined;
  }

  async calculateHashAsync() {
    if (!this.request.contentHash()) {
      const result = this.request.populateContentHash();
      return result instanceof Promise ? await result : result;
    }
    return undefined;
  }

  contentHashMismatch() {
    if (!this.request.contentHash()) return false;
    const result = this.request.contentHashMismatch();
    return result instanceof Promise ? false : result;
  }

  async contentHashMismatchAsync() {
    if (!this.request.contentHash()) return false;
    const result = this.request.contentHashMismatch();
    return result instanceof Promise ? await result : result;
  }

  signHeader(header) {
    return this.request.setAuthHeader(header);
  }
}

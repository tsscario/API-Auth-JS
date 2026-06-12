export class ApiAuthError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ApiAuthError';
  }
}

export class UnknownHTTPRequest extends ApiAuthError {
  constructor(message) {
    super(message);
    this.name = 'UnknownHTTPRequest';
  }
}

export class InvalidRequestDigest extends ApiAuthError {
  constructor(message = 'Request digest does not match expected digest') {
    super(message);
    this.name = 'InvalidRequestDigest';
  }
}

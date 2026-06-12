import { ApiAuth } from '../api-auth.js';

/**
 * Axios request interceptor that signs outgoing requests with ApiAuth HMAC.
 *
 * @param {string} accessId
 * @param {string} secretKey
 * @param {object} options - Same options as ApiAuth.sign (digest, overrideHttpMethod, etc.)
 */
export function createAxiosAuthInterceptor(accessId, secretKey, options = {}) {
  return (config) => {
    ApiAuth.sign(config, accessId, secretKey, options);
    return config;
  };
}

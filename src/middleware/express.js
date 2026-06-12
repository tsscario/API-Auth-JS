import { ApiAuth } from '../api-auth.js';

/**
 * Express middleware that authenticates requests using ApiAuth HMAC signatures.
 *
 * @param {function(req): Promise<{secretKey: string}|null>|{secretKey: string}|null} findAccount
 *   Callback that receives the request and returns the account with secretKey, or null.
 */
export function apiAuthMiddleware(findAccount) {
  return async (req, res, next) => {
    const accessId = ApiAuth.accessId(req);

    if (!accessId) {
      res.status(401).send('Unauthorized');
      return;
    }

    const account = await findAccount(req, accessId);

    if (!account?.secretKey) {
      res.status(401).send('Unauthorized');
      return;
    }

    const isAuthentic = await ApiAuth.authenticAsync(req, account.secretKey);

    if (!isAuthentic) {
      res.status(401).send('Unauthorized');
      return;
    }

    req.apiAuthAccount = account;
    next();
  };
}

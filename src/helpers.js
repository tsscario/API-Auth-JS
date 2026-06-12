import { createHash } from 'node:crypto';

export function b64Encode(bufferOrString) {
  const buffer = Buffer.isBuffer(bufferOrString)
    ? bufferOrString
    : Buffer.from(bufferOrString);
  return buffer.toString('base64');
}

export function sha256Base64Digest(string) {
  const data = Buffer.isBuffer(string) ? string : Buffer.from(string ?? '');
  return createHash('sha256').update(data).digest('base64');
}

export function capitalizeKeys(hash) {
  const capitalized = {};
  for (const [key, value] of Object.entries(hash)) {
    capitalized[String(key).toUpperCase()] = value;
  }
  return capitalized;
}

export function valueBlank(value) {
  if (value === null || value === undefined || value === false) return true;
  if (typeof value === 'string' || Array.isArray(value)) return value.length === 0;
  if (typeof value === 'object') return Object.keys(value).length === 0;
  return false;
}

export function valuePresent(value) {
  return !valueBlank(value);
}

export function canonicalRequestUri(baseUrl, additionalQuery = null) {
  const base = String(baseUrl ?? '');
  if (!base) return '/';

  try {
    if (base.startsWith('http://') || base.startsWith('https://')) {
      const uri = new URL(base);
      const mergedQuery = mergeQueryStrings(
        uri.search ? uri.search.slice(1) : null,
        normalizeQueryComponent(additionalQuery)
      );
      const path = uri.pathname || '/';
      return mergedQuery ? `${path}?${mergedQuery}` : path;
    }

    const qIndex = base.indexOf('?');
    const path = qIndex >= 0 ? base.slice(0, qIndex) : base;
    const query = qIndex >= 0 ? base.slice(qIndex + 1) : null;
    const mergedQuery = mergeQueryStrings(query, normalizeQueryComponent(additionalQuery));
    const result = mergedQuery ? `${path}?${mergedQuery}` : path;
    return valuePresent(result) ? result : '/';
  } catch {
    return '/';
  }
}

function mergeQueryStrings(...queries) {
  const combined = queries
    .filter((q) => q != null)
    .map((q) => String(q))
    .filter((q) => q.length > 0)
    .join('&');
  return combined.length === 0 ? null : combined;
}

function normalizeQueryComponent(component) {
  if (component == null) return null;
  if (typeof component === 'string') return component.length === 0 ? null : component;
  if (typeof component === 'object') {
    if (Object.keys(component).length === 0) return null;
    return new URLSearchParams(component).toString();
  }
  return String(component);
}

export function httpDate(date = new Date()) {
  return date.toUTCString();
}

export function parseHttpDate(dateString) {
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) {
    throw new Error('Invalid HTTP date');
  }
  return date;
}

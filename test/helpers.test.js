import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  b64Encode,
  capitalizeKeys,
  canonicalRequestUri,
} from '../src/helpers.js';

describe('helpers', () => {
  it('strips newline on Base64 encoding', () => {
    assert.doesNotMatch(b64Encode('some string'), /\n/);
  });

  it('upcases hash keys', () => {
    const result = capitalizeKeys({ JoE: 'rOOLz' });
    assert.equal(result.JOE, 'rOOLz');
  });

  it('returns / for host-only URLs', () => {
    assert.equal(canonicalRequestUri('https://google.com'), '/');
    assert.equal(canonicalRequestUri('https://google.com/'), '/');
  });

  it('preserves query strings in canonical URI', () => {
    assert.equal(
      canonicalRequestUri('https://google.com/?redirect_to=https://www.example.com'),
      '/?redirect_to=https://www.example.com'
    );
  });
});

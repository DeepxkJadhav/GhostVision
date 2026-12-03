import { describe, expect, it } from 'vitest';
import { encodeInlineRequest } from './elevation';

describe('elevated request transport', () => {
  it('carries the approved request inline as base64', () => {
    const request = {
      protocol_version: 1,
      correlation_id: 'batch-123',
      approved_action_ids: ['flush-dns'],
      allow_advanced: false,
      allow_without_restore_point: false,
    };

    const encoded = encodeInlineRequest(request);

    // The payload travels on the fixed command line, so it must not contain
    // characters that could split or quote an argument.
    expect(encoded).not.toMatch(/\s/u);
    expect(Buffer.from(encoded, 'base64').toString('utf8')).toBe(JSON.stringify(request));
  });

  it('encodes an empty service request without changing it', () => {
    expect(Buffer.from(encodeInlineRequest({}), 'base64').toString('utf8')).toBe('{}');
  });
});

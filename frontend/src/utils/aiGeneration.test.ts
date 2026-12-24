import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { showsValidation } from './aiGeneration.ts';

describe('showsValidation', () => {
  it('is off without an answer', () => {
    assert.equal(showsValidation(null), false);
    assert.equal(showsValidation(undefined), false);
  });
  it('is off when the provider call failed: only its error shows', () => {
    assert.equal(showsValidation({ ok: false, parser: null, provider_failed: true }), false);
    assert.equal(showsValidation({ ok: false, rule: null, provider_failed: true }), false);
  });
  it('stays on for a real validation failure and for a valid result', () => {
    assert.equal(showsValidation({ ok: false, parser: { name: 'x' } }), true);
    assert.equal(showsValidation({ ok: false, rule: { name: 'x' } }), true);
    assert.equal(showsValidation({ ok: true, rule: { name: 'x' } }), true);
    // The model answered, with something that isn't JSON.
    assert.equal(showsValidation({ ok: false, parser: null }), true);
  });
  it('keeps the invalid draft of an earlier attempt when a later provider call fails', () => {
    assert.equal(showsValidation({ ok: false, parser: { name: 'x' }, provider_failed: true }), true);
    assert.equal(showsValidation({ ok: false, rule: { name: 'x' }, provider_failed: true }), true);
  });
});

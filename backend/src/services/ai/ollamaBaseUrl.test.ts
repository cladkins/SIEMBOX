/**
 * Ollama base URLs given with /v1 or /api (aiService.ts: ollamaBaseUrl), and
 * how the builders report a provider call that failed (provider_failed).
 * Pure: fetch is stubbed, no database. Run with `npm test` (tsx --test).
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import {
  AiConfig,
  AiProvider,
  callProviderChat,
  generateDetection,
  generateParser,
  keyTarget,
  ollamaBaseUrl,
  planAiSave,
  resolveAiSettings,
} from './aiService';
import { CredentialEncryption } from '../credentials/credentialEncryption';
// The Settings page's copy, checked against this one.
import {
  keyTargetOf,
  ollamaBaseUrl as pageOllamaBaseUrl,
  ollamaBaseUrlNote,
} from '../../../../frontend/src/views/settings/aiKeyTarget';

process.env.CREDENTIAL_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** The URLs requested; every request gets `body` with `status`. */
function stubFetch(status: number, body: string): string[] {
  const urls: string[] = [];
  globalThis.fetch = (async (url: any) => {
    urls.push(String(url));
    return new Response(body, { status });
  }) as typeof fetch;
  return urls;
}

const HOST = 'http://ollama.example.test:11434';
const CASES: Array<[string, string]> = [
  [HOST, HOST],
  [`${HOST}/`, HOST],
  [`${HOST}//`, HOST],
  [`${HOST}/v1`, HOST],
  [`${HOST}/v1/`, HOST],
  [`${HOST}/api`, HOST],
  [`${HOST}/api//`, HOST],
  [`${HOST}//v1`, HOST],
  [`${HOST}/V1`, HOST],
  [` ${HOST}/v1/ `, HOST],
  // A reverse proxy's own path stays.
  ['https://proxy.example.test/ollama', 'https://proxy.example.test/ollama'],
  ['https://proxy.example.test/ollama/v1', 'https://proxy.example.test/ollama'],
  // Only a whole last path segment counts, never the host.
  ['http://api', 'http://api'],
  ['http://v1/', 'http://v1'],
  ['http://api/api', 'http://api'],
  [`${HOST}/myapi`, `${HOST}/myapi`],
  [`${HOST}/v1beta`, `${HOST}/v1beta`],
  ['not a url/', 'not a url'],
];

test('ollamaBaseUrl: drops /v1, /api and trailing slashes; the page agrees', () => {
  for (const [raw, want] of CASES) {
    assert.equal(ollamaBaseUrl(raw), want, raw);
    assert.equal(pageOllamaBaseUrl(raw), want, `page: ${raw}`);
    assert.equal(keyTargetOf('ollama', raw), keyTarget('ollama', raw), `target: ${raw}`);
  }
});

test('ollama requests go to /api/chat for a base URL already saved with a suffix', async () => {
  for (const [raw, want] of CASES.slice(0, 12)) {
    const urls = stubFetch(200, JSON.stringify({ message: { content: 'ok' } }));
    const { provider, model, baseUrl } = resolveAiSettings({ ai_provider: 'ollama', ai_base_url: raw }).main;
    await callProviderChat({ provider, model, baseUrl }, [{ role: 'user', content: 'hi' }]);
    assert.deepEqual(urls, [`${want}/api/chat`], raw);
  }
});

test('other providers keep their /v1', async () => {
  const urls = stubFetch(200, JSON.stringify({ choices: [{ message: { content: 'ok' } }] }));
  const cfg: AiConfig = { provider: 'openai', model: 'm', apiKey: 'k', baseUrl: 'http://llm.example.test/v1' };
  await callProviderChat(cfg, [{ role: 'user', content: 'hi' }]);
  assert.deepEqual(urls, ['http://llm.example.test/v1/chat/completions']);
  const saved = planAiSave('main', {}, { provider: 'openai', baseUrl: 'http://llm.example.test/v1' });
  assert.equal(saved.ai_base_url, 'http://llm.example.test/v1');
});

test('a save stores the Ollama base URL as it is used, for every config', () => {
  const save = (scope: 'main' | 'chat' | 'triage', provider: AiProvider) =>
    planAiSave(scope, {}, { provider, baseUrl: `${HOST}/v1/` });
  assert.equal(save('main', 'ollama').ai_base_url, HOST);
  assert.equal(save('chat', 'ollama').ai_chat_base_url, HOST);
  assert.equal(save('triage', 'ollama').ai_triage_base_url, HOST);
  // The provider already saved counts when the request leaves it out.
  assert.equal(planAiSave('main', { ai_provider: 'ollama' }, { baseUrl: `${HOST}/api` }).ai_base_url, HOST);
});

test('a key recorded for an Ollama base URL with /v1 still counts as saved for it', () => {
  const apiKey = 'k';
  const keyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
  const seal = (s: string) => JSON.stringify(CredentialEncryption.encrypt(s));
  const before = {
    ai_provider: 'ollama',
    ai_base_url: `${HOST}/v1`,
    ai_api_key: seal(apiKey),
    ai_api_key_target: seal(JSON.stringify({ target: `ollama ${HOST}/v1`, keyHash })),
  };
  assert.equal(resolveAiSettings(before).main.keyMismatch, false);
  // Saving the form unchanged, or without the suffix, asks for no key.
  assert.equal(planAiSave('main', before, { provider: 'ollama', baseUrl: `${HOST}/v1` }).ai_base_url, HOST);
  assert.equal(planAiSave('main', before, { provider: 'ollama', baseUrl: HOST }).ai_base_url, HOST);
});

test('the settings page says which address is used, only when a suffix is dropped', () => {
  assert.ok(ollamaBaseUrlNote('ollama', `${HOST}/v1/`).endsWith(`it uses ${HOST}`));
  assert.ok(ollamaBaseUrlNote('ollama', `${HOST}/api`).includes('/api/chat'));
  for (const url of ['', HOST, `${HOST}/`]) assert.equal(ollamaBaseUrlNote('ollama', url), '', url);
  assert.equal(ollamaBaseUrlNote('openai', `${HOST}/v1`), '');
});

const OLLAMA: AiConfig = { provider: 'ollama', model: 'm', baseUrl: HOST };

test('builders: a failed provider call is marked, with its error and nothing validated', async () => {
  stubFetch(404, '404 page not found');
  const p = await generateParser({ sample: 'x' }, undefined, OLLAMA);
  assert.deepEqual([p.ok, p.provider_failed, p.parser, p.validation], [false, true, null, null]);
  assert.equal(p.error, 'Ollama API 404: 404 page not found');
  const r = await generateDetection({ description: 'x' }, undefined, OLLAMA);
  assert.deepEqual([r.ok, r.provider_failed, r.rule, r.validation], [false, true, null, null]);
  assert.equal(r.error, 'Ollama API 404: 404 page not found');
});

test('builders: output that fails validation or is not JSON is not a provider failure', async () => {
  const p = await generateParser({ sample: 'x', maxAttempts: 1 }, async () => '{"name":"x"}', OLLAMA);
  assert.equal(p.provider_failed, undefined);
  assert.ok(p.validation!.errors.length > 0);
  const r = await generateDetection({ description: 'x', maxAttempts: 1 }, async () => '{"name":"x"}', OLLAMA);
  assert.equal(r.provider_failed, undefined);
  assert.ok(r.validation!.errors.length > 0);
  const text = await generateParser({ sample: 'x' }, async () => 'not json', OLLAMA);
  assert.equal(text.provider_failed, undefined);
});

test('builders: a provider failure after an invalid attempt keeps that draft', async () => {
  let calls = 0;
  const complete = async () => {
    if (++calls > 1) throw new Error('Ollama API 500: boom');
    return '{"name":"x"}';
  };
  const p = await generateParser({ sample: 'x' }, complete, OLLAMA);
  assert.deepEqual([p.provider_failed, p.attempts, p.error], [true, 2, 'Ollama API 500: boom']);
  assert.ok(p.parser && p.validation!.errors.length > 0);
});

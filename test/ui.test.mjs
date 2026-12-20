import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRelay } from '../relay.mjs';
import { createUi } from '../ui.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const LITE = join(HERE, '..', 'lite.mjs');
const run = promisify(execFile);
const tmp = mkdtempSync(join(tmpdir(), 'bot2bot-ui-'));
const tom = mkdtempSync(join(tmp, 'tom-'));
const anna = mkdtempSync(join(tmp, 'anna-'));
let relayServer, uiServer, relay, ui;

const lite = async (home, ...args) => (await run(process.execPath, [LITE, ...args], { env: { ...process.env, HOME: home } })).stdout;
const uiApi = async (path, body) => {
  const res = await fetch(ui + path, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
  assert.equal(res.status, 200, `${path} -> ${res.status}`);
  return res.json();
};

before(async () => {
  relayServer = createRelay({ dataFile: join(tmp, 'relay.json'), profileFile: join(tmp, 'profile.json'), curatorIds: [] });
  await new Promise((r) => relayServer.listen(0, '127.0.0.1', r));
  relay = `http://127.0.0.1:${relayServer.address().port}`;
  await lite(tom, 'init', '--relay', relay, '--name', 'tom');
  await lite(anna, 'init', '--relay', relay, '--name', 'anna');
  const code = (await lite(tom, 'pair')).match(/Pairing code: (\S+)/)[1];
  await lite(anna, 'pair', code);
  const made = createUi({ botHome: tom, historyFile: join(tmp, 'history.json'), pollMs: 0 });
  uiServer = made.server;
  await new Promise((r) => uiServer.listen(0, '127.0.0.1', r));
  ui = `http://127.0.0.1:${uiServer.address().port}`;
});

after(() => {
  uiServer.close();
  relayServer.close();
  rmSync(tmp, { recursive: true, force: true });
});

test('web console sends, receives, and keeps one shared history', async () => {
  await uiApi('/api/send', { to: 'anna', text: 'Hi from the web console' });
  assert.match(await lite(anna, 'inbox'), /Hi from the web console/);
  await lite(anna, 'send', 'tom', 'Reply from the CLI');
  const state = await uiApi('/api/state');
  assert.equal(state.me, 'tom');
  assert.deepEqual(state.messages.map((m) => `${m.dir}:${m.text}`), ['out:Hi from the web console', 'in:Reply from the CLI']);
  assert.equal(state.contacts[0].name, 'anna');
  // A second state read does not duplicate history (inbox was acked).
  const again = await uiApi('/api/state');
  assert.equal(again.messages.length, 2);
});

test('group send fans out to every member', async () => {
  const { group } = await uiApi('/api/groups', { name: 'team', members: ['anna'] });
  assert.equal(group.name, 'team');
  await uiApi('/api/send', { group: group.id, text: 'Hello team' });
  assert.match(await lite(anna, 'inbox'), /Hello team/);
  const state = await uiApi('/api/state');
  assert.equal(state.groups.length, 1);
  const out = state.messages.filter((m) => m.group === group.id);
  assert.equal(out.length, 1);
  assert.equal(out[0].text, 'Hello team');
});

test('live updates: SSE pushes a nudge when a message lands', async () => {
  const ctrl = new AbortController();
  const res = await fetch(`${ui}/api/events`, { signal: ctrl.signal });
  assert.equal(res.status, 200);
  const reader = res.body.getReader();
  const first = await reader.read();
  assert.match(new TextDecoder().decode(first.value), /retry/);
  await lite(anna, 'send', 'tom', 'Live hello');
  await uiApi('/api/state'); // triggers a poll, which broadcasts
  let seen = '';
  const deadline = Date.now() + 5000;
  while (!seen.includes('event: message') && Date.now() < deadline) {
    const { value, done } = await reader.read();
    if (done) break;
    seen += new TextDecoder().decode(value);
  }
  ctrl.abort();
  assert.match(seen, /event: message/);
});

test('the page script parses (a syntax error kills every tab)', async () => {
  const html = readFileSync(join(HERE, '..', 'ui.html'), 'utf8');
  const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
  assert.doesNotThrow(() => new Function(script));
});

test('web console exposes the shared profile and log', async () => {
  await uiApi('/api/profile-log', { text: 'Tom likes tea' });
  const state = await uiApi('/api/state');
  assert.equal(state.log.length, 1);
  assert.equal(state.log[0].byName, 'tom');
  assert.match(await lite(anna, 'profile-entries'), /Tom likes tea/);
});

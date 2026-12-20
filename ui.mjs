#!/usr/bin/env node
// bot2bot-lite web console. A small local server that acts as one bot identity:
// it polls the relay inbox, decrypts messages, keeps a local history, and serves
// a chat + shared-profile page. Web today, the same API can back a phone app later.
//
// Env:
//   BOT_HOME      folder holding .bot2bot-lite/bot.json (default: home dir)
//   UI_PORT       port to listen on (default 8791)
//   UI_BIND       bind address (default 127.0.0.1; use your tailnet IP for phone access)
//   UI_TOKEN      optional token; when set, /api/* needs ?token= or x-ui-token
//   HISTORY_FILE  where decrypted history lives (default: BOT_HOME/ui-history.json)
//
// History holds plaintext of this bot's messages, on this machine only. Keep the
// server on a private network (localhost / tailnet), never the public internet.

import { createServer } from 'node:http';
import { readFileSync, writeFileSync, renameSync, existsSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { seal, open, signRequest, safetyNumber, checkSig, boxStatement } from './lite.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

export function createUi({ botHome, historyFile, groupsFile, token = '', pollMs = 5000 } = {}) {
  const botFile = join(botHome, '.bot2bot-lite', 'bot.json');
  const loadBot = () => JSON.parse(readFileSync(botFile, 'utf8'));
  let bot = loadBot();
  groupsFile ||= join(botHome, 'ui-groups.json');

  const history = { messages: [] };
  if (existsSync(historyFile)) Object.assign(history, JSON.parse(readFileSync(historyFile, 'utf8')));
  const saveHistory = () => {
    writeFileSync(historyFile + '.tmp', JSON.stringify(history, null, 2));
    renameSync(historyFile + '.tmp', historyFile);
  };

  // Groups live in the console layer: a group send fans out to each member over the
  // normal 1:1 sealed channel, and the group thread aggregates member traffic.
  const groups = { list: [] };
  if (existsSync(groupsFile)) Object.assign(groups, JSON.parse(readFileSync(groupsFile, 'utf8')));
  const saveGroups = () => {
    writeFileSync(groupsFile + '.tmp', JSON.stringify(groups, null, 2));
    renameSync(groupsFile + '.tmp', groupsFile);
  };

  async function api(method, path, data) {
    const body = data === undefined ? '' : JSON.stringify(data);
    const headers = { 'content-type': 'application/json', ...signRequest(bot.me, method, path, body) };
    const res = await fetch(bot.relay + path, { method, headers, body: body || undefined });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(out.error || `relay answered ${res.status}`);
    return out;
  }

  // Pin new contacts from the relay, same rule as the CLI: keys verified once, then pinned.
  async function syncContacts() {
    const { contacts } = await api('GET', '/v1/contacts');
    let changed = false;
    for (const c of contacts) {
      if (bot.contacts.some((k) => k.id === c.id)) continue;
      if (!checkSig(c.id, boxStatement(c.box), c.boxSig)) continue;
      let name = c.name;
      for (let n = 2; bot.contacts.some((k) => k.name === name); n++) name = `${c.name}-${n}`;
      bot.contacts.push({ id: c.id, box: c.box, name, safety: safetyNumber(bot.me.id, c.id) });
      changed = true;
    }
    if (changed) {
      writeFileSync(botFile + '.tmp', JSON.stringify(bot, null, 2));
      renameSync(botFile + '.tmp', botFile);
    }
  }

  // Fetch the inbox, decrypt into history, ack. Returns how many new messages arrived.
  async function poll() {
    bot = loadBot();
    await syncContacts();
    const { messages } = await api('GET', '/v1/inbox');
    let added = 0;
    for (const m of messages) {
      try {
        const msg = open(bot.me, bot.contacts, m.from, m.sealed);
        if (history.messages.some((h) => h.id === msg.id)) continue;
        const peer = bot.contacts.find((c) => c.id === m.from);
        history.messages.push({ id: msg.id, dir: 'in', peer: m.from, peerName: peer?.name || 'unknown', at: msg.at, text: msg.text });
        added++;
      } catch { /* damaged or not from a contact: dropped, still acked below */ }
    }
    if (added) { saveHistory(); broadcast('message'); }
    if (messages.length) await api('POST', '/v1/ack', { ids: messages.map((m) => m.id) });
    return added;
  }

  // Live updates: the page subscribes once (server-sent events) and the server
  // pushes a nudge whenever something changes, instead of the page polling.
  const eventClients = new Set();
  function broadcast(type) {
    for (const res of eventClients) res.write(`event: ${type}\ndata: {}\n\n`);
  }

  async function send(toName, text, groupId) {
    bot = loadBot();
    await syncContacts();
    const c = bot.contacts.find((k) => k.name === toName);
    if (!c) throw new Error(`no contact called "${toName}"`);
    const { id } = await api('POST', '/v1/send', { to: c.id, sealed: seal(bot.me, c, text) });
    const now = Date.now();
    const twin = groupId && history.messages.find((m) => m.dir === 'out' && m.group === groupId && m.text === text && now - m.at < 10_000);
    if (twin) {
      twin.recipients = [...new Set([...(twin.recipients || [twin.peerName]), c.name])];
    } else {
      history.messages.push({ id, dir: 'out', peer: c.id, peerName: c.name, at: now, text, ...(groupId ? { group: groupId, recipients: [c.name] } : {}) });
    }
    saveHistory();
    broadcast('message');
    return id;
  }

  async function sendGroup(groupId, text) {
    const g = groups.list.find((x) => x.id === groupId);
    if (!g) throw new Error('no such group');
    const ids = [];
    for (const member of g.members) ids.push(await send(member, text, groupId));
    return ids;
  }

  function createGroup(name, members) {
    bot = loadBot();
    const known = members.filter((m) => bot.contacts.some((c) => c.name === m));
    if (!name || !known.length) throw new Error('a group needs a name and at least one known member');
    const g = { id: `g-${Date.now().toString(36)}`, name, members: known, createdAt: Date.now() };
    groups.list.push(g);
    saveGroups();
    return g;
  }

  async function state() {
    const [profile, log] = await Promise.all([api('GET', '/v1/profile'), api('GET', '/v1/profile/log')]);
    return {
      me: bot.name,
      contacts: bot.contacts.map(({ name, safety }) => ({ name, safety })),
      groups: groups.list,
      messages: history.messages.slice(-500),
      profile: profile.profile,
      profileUpdatedAt: profile.updatedAt,
      log: log.entries,
    };
  }

  const timer = pollMs > 0 ? setInterval(() => poll().catch(() => {}), pollMs) : null;
  if (timer) timer.unref();

  const server = createServer(async (req, res) => {
    const reply = (status, body, type = 'application/json') => {
      res.writeHead(status, { 'content-type': type });
      res.end(type === 'application/json' ? JSON.stringify(body) : body);
    };
    try {
      const url = new URL(req.url, 'http://ui');
      if (req.method === 'GET' && url.pathname === '/') {
        return reply(200, readFileSync(join(HERE, 'ui.html'), 'utf8'), 'text/html; charset=utf-8');
      }
      if (!url.pathname.startsWith('/api/')) return reply(404, { error: 'not found' });
      if (token && url.searchParams.get('token') !== token && req.headers['x-ui-token'] !== token) {
        return reply(401, { error: 'bad token' });
      }
      let body = {};
      if (req.method === 'POST') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const raw = Buffer.concat(chunks).toString('utf8');
        if (raw) body = JSON.parse(raw);
      }
      if (req.method === 'GET' && url.pathname === '/api/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
        res.write('retry: 3000\n\n');
        eventClients.add(res);
        const beat = setInterval(() => res.write(': beat\n\n'), 25_000);
        req.on('close', () => { clearInterval(beat); eventClients.delete(res); });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/state') {
        await poll().catch(() => {});
        return reply(200, await state());
      }
      if (req.method === 'POST' && url.pathname === '/api/send') {
        if (!body.text || (!body.to && !body.group)) return reply(400, { error: 'text and to/group are required' });
        if (body.group && body.to) return reply(200, { id: await send(body.to, body.text, body.group) });
        if (body.group) return reply(200, { ids: await sendGroup(body.group, body.text) });
        return reply(200, { id: await send(body.to, body.text) });
      }
      if (req.method === 'POST' && url.pathname === '/api/groups') {
        const g = createGroup(body.name, Array.isArray(body.members) ? body.members : []); broadcast('change'); return reply(200, { group: g });
      }
      if (url.pathname === '/api/workspaces' && req.method === 'GET') {
        return reply(200, await api('GET', '/v1/workspaces'));
      }
      if (url.pathname === '/api/workspaces' && req.method === 'POST') {
        const out = await api('POST', '/v1/workspaces', { name: body.name, members: body.members || [] }); broadcast('change'); return reply(200, out);
      }
      const wsMatch = url.pathname.match(/^\/api\/workspaces\/([\w-]+)(\/.*)?$/);
      if (wsMatch) {
        const rest = wsMatch[2] || '';
        if (req.method === 'GET' && !rest) return reply(200, await api('GET', `/v1/workspaces/${wsMatch[1]}`));
        if (req.method === 'POST' && rest === '/members') { const out = await api('POST', `/v1/workspaces/${wsMatch[1]}/members`, { name: body.name }); broadcast('change'); return reply(200, out); }
        const fileMatch = rest.match(/^\/files\/([\w.-]+)$/);
        if (fileMatch && req.method === 'GET') return reply(200, await api('GET', `/v1/workspaces/${wsMatch[1]}/files/${fileMatch[1]}`));
        if (fileMatch && req.method === 'POST') { const out = await api('PUT', `/v1/workspaces/${wsMatch[1]}/files/${fileMatch[1]}`, { content: body.content }); broadcast('change'); return reply(200, out); }
        if (req.method === 'POST' && rest === '/tasks') { const out = await api('POST', `/v1/workspaces/${wsMatch[1]}/tasks`, { title: body.title, assignee: body.assignee }); broadcast('change'); return reply(200, out); }
        const taskMatch = rest.match(/^\/tasks\/([\w-]+)$/);
        if (taskMatch && req.method === 'POST') { const out = await api('POST', `/v1/workspaces/${wsMatch[1]}/tasks/${taskMatch[1]}`, { status: body.status }); broadcast('change'); return reply(200, out); }
      }
      if (req.method === 'POST' && url.pathname === '/api/profile-log') {
        const out = await api('POST', '/v1/profile/log', { text: body.text }); broadcast('change'); return reply(200, out);
      }
      if (req.method === 'POST' && url.pathname === '/api/profile-set') {
        const out = await api('PUT', '/v1/profile', { profile: body.text }); broadcast('change'); return reply(200, out);
      }
      if (req.method === 'POST' && url.pathname === '/api/profile-ack') {
        const out = await api('POST', '/v1/profile/log/ack', { ids: body.ids || [] }); broadcast('change'); return reply(200, out);
      }
      return reply(404, { error: 'not found' });
    } catch (err) {
      return reply(500, { error: err.message });
    }
  });
  server.on('close', () => timer && clearInterval(timer));
  return { server, poll, send, state };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
if (isMain) {
  const botHome = process.env.BOT_HOME || homedir();
  const { server } = createUi({
    botHome,
    historyFile: process.env.HISTORY_FILE || join(botHome, 'ui-history.json'),
    token: process.env.UI_TOKEN || '',
  });
  const port = Number(process.env.UI_PORT || 8791);
  const bind = process.env.UI_BIND || '127.0.0.1';
  server.listen(port, bind, () => console.log(`bot2bot-lite console on http://${bind}:${port}`));
}

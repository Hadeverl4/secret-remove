'use strict';
/* Cầu nối cho SecretRemove.exe: nhận một yêu cầu JSON ở stdin, trả một JSON ở stdout. */
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const W = require('./workspace.js'), R = require('../engine.js');
const docker = args => spawnSync('docker', args, { encoding: 'utf8', timeout: 20000 });
const lines = r => (r.stdout || '').split(/\s+/).filter(Boolean);
const text = v => { if (typeof v !== 'string' || !v.trim()) throw new Error('thiếu đường dẫn'); return v.trim(); };
const brief = r => ({ skipped: r.skipped.length, again: r.report.again, names: r.report.names.slice(0, 40).map(n => n.name), read: r.report.read });
const view = c => ({ path: c.path, kind: c.kind, block: c.block, warn: c.warn, secrets: c.secrets || [] });

const VERBS = {
  check() {
    const info = docker(['info', '--format', '{{.ServerVersion}}']);
    return { node: process.versions.node, docker: info.error ? 'missing' : info.status === 0 ? 'ok' : 'stopped', image: info.status === 0 && docker(['image', 'inspect', 'secret-remove-ai']).status === 0 };
  },
  list: () => ({ list: W.list() }),
  suggest() { const root = path.join((process.env.SystemDrive || 'C:') + path.sep, 'ai'); let i = 1; while (fs.existsSync(path.join(root, 'du-an-' + i))) i++; return { ws: path.join(root, 'du-an-' + i) }; },
  async open(q) {
    const s = q.settings || {}, settings = { options: { ...s.options, ...(q.max ? R.MAX_LEVEL : {}) } };
    for (const k of ['company', 'custom', 'keys', 'allow', 'ignore']) settings[k] = Array.isArray(s[k]) ? s[k] : [];
    if (!path.isAbsolute(text(q.src)) || !path.isAbsolute(text(q.ws))) throw new Error('cần đường dẫn đầy đủ, ví dụ C:\\ai\\du-an-1');
    const r = await W.open(q.src.trim(), q.ws.trim(), settings);
    return { ws: r.ws, count: r.count, hidden: r.hidden, company: settings.company.some(c => c.trim()), ...brief(r) };
  },
  async refresh(q) { const r = await W.refresh(text(q.ws)); return { updated: r.updated.length, conflict: r.conflict, ...brief(r) }; },
  status(q) {
    const ws = text(q.ws), a = W.changes(ws), d = a.list.length ? W.diff(ws) : '';
    if (W.changes(ws).digest !== a.digest) throw new Error('AI đang ghi file, hãy bấm lại sau vài giây');
    return { digest: a.digest, list: a.list.map(view), diff: d.length > 600000 ? d.slice(0, 600000) : d, cut: d.length > 600000 };
  },
  apply(q) {
    if (typeof q.digest !== 'string') throw new Error('hãy xem thay đổi trước khi ghi');
    const r = W.apply(text(q.ws), { expect: q.digest, allowSecrets: q.allowSecrets === true, allowDelete: q.allowDelete === true });
    return { done: r.done.map(view), left: r.left.map(([c, why]) => ({ path: c.path, why })), backup: r.backup };
  },
  mcp(q) {
    const r = spawnSync(process.execPath, [path.join(__dirname, 'ai.js'), 'mcp', text(q.ws)], { encoding: 'utf8' });
    if (r.status !== 0) throw new Error((r.stderr || '').trim().split('\n').pop().replace(/^Lỗi: /, '') || 'không tạo được cấu hình');
    return { config: r.stdout.trim() };
  },
  stop() {
    const ids = lines(docker(['ps', '-aq', '--filter', 'ancestor=secret-remove-ai']));
    // Proxy và container soạn thảo có thể thuộc image đời trước nên tìm thêm theo tên
    for (const n of ['secret-remove-proxy', 'secret-remove-editor']) ids.push(...lines(docker(['ps', '-aq', '--filter', `name=^${n}$`])));
    const all = [...new Set(ids)];
    if (all.length && docker(['rm', '-f', ...all]).status !== 0) throw new Error('không dừng được container');
    return { stopped: all.length };
  },
};

(async () => {
  let out;
  try {
    const q = JSON.parse(fs.readFileSync(0, 'utf8'));
    if (!Object.prototype.hasOwnProperty.call(VERBS, q.verb)) throw new Error('yêu cầu không hợp lệ');
    out = { ok: true, ...(await VERBS[q.verb](q)) };
  } catch (e) { out = { ok: false, error: e.message }; }
  process.stdout.write(JSON.stringify(out));
})();

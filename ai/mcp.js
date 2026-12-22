'use strict';
/* MCP server (stdio) chỉ thấy đúng một thư mục đã lọc. Không có công cụ chạy lệnh,
   không có công cụ ghi về source gốc. Được thiết kế để chạy trong Docker với --network none. */
const fs = require('fs'), path = require('path'), readline = require('readline');
const ROOT = fs.realpathSync.native(path.resolve(process.argv[2] || '/workspace'));
const MAX = 200000, SKIP = new Set(['.git', 'node_modules']);
const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const GUIDE = 'This is a sanitized copy of a private codebase. Tokens such as REDACTED_PASSWORD_1 stand for real values that you must not guess or ask for. Keep every token exactly as written; the same token always means the same value. Never invent new REDACTED_ tokens. If a real value or a missing file is needed, tell the user. A human reviews your changes before they reach the real source.';

const inside = p => { const r = path.relative(ROOT, p); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };
/** Trả đường dẫn tuyệt đối nằm chắc trong ROOT, kể cả khi có symlink ở giữa. */
function safe(rel) {
  if (typeof rel !== 'string' || rel.includes('\0')) throw new Error('invalid path');
  const full = path.resolve(ROOT, rel || '.');
  if (!inside(full) || (process.platform === 'win32' && /:/.test(path.relative(ROOT, full)))) throw new Error('path is outside the workspace');
  let p = full;
  for (;;) {
    let st = null; try { st = fs.lstatSync(p); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'ENOTDIR') throw new Error('cannot access path'); }
    if (st) { if (st.isSymbolicLink() || !inside(fs.realpathSync.native(p))) throw new Error('path is outside the workspace'); if (p === ROOT) break; }
    p = path.dirname(p);
    if (!inside(p)) break;
  }
  return full;
}
function* files(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const f = path.join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP.has(e.name)) yield* files(f); } else if (e.isFile()) yield f;
  }
}
const show = f => path.relative(ROOT, f).split(path.sep).join('/');
const str = (description) => ({ type: 'string', description });
const TOOLS = {
  list_files: { description: 'List files in the workspace.', props: { path: str('Folder, default is the root') }, req: [], run: a => { const o = []; for (const f of files(safe(a.path || '.'))) { if (o.length >= 5000) { o.push('... (truncated)'); break; } o.push(show(f)); } return o.join('\n') || '(empty)'; } },
  read_file: { description: 'Read a text file.', props: { path: str('File path'), offset: { type: 'integer', description: 'First line, from 1' }, limit: { type: 'integer', description: 'Number of lines' } }, req: ['path'], run: a => {
    let t = fs.readFileSync(safe(a.path), 'utf8');
    if (a.offset || a.limit) { const s = Math.max(1, a.offset || 1) - 1; t = t.split('\n').slice(s, a.limit ? s + a.limit : undefined).join('\n'); }
    return t.length > MAX ? t.slice(0, MAX) + '\n... (truncated, use offset and limit)' : t;
  } },
  search: { description: 'Find lines containing a text (case-insensitive, not a regex).', props: { query: str('Text to find'), path: str('Folder, default is the root') }, req: ['query'], run: a => {
    const q = String(a.query).toLowerCase(), o = []; if (!q) throw new Error('empty query');
    for (const f of files(safe(a.path || '.'))) {
      const lines = fs.readFileSync(f, 'utf8').split('\n');
      for (let i = 0; i < lines.length; i++) if (lines[i].toLowerCase().includes(q)) { o.push(`${show(f)}:${i + 1}: ${lines[i].trim().slice(0, 300)}`); if (o.length >= 500) return o.join('\n') + '\n... (truncated)'; }
    }
    return o.join('\n') || 'No matches';
  } },
  write_file: { description: 'Create or overwrite a text file.', props: { path: str('File path'), content: str('Full content') }, req: ['path', 'content'], run: a => { const f = safe(a.path); if (f === ROOT) throw new Error('invalid path'); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, a.content); return 'Written ' + show(f); } },
  edit_file: { description: 'Replace text that occurs exactly once in a file.', props: { path: str('File path'), old_text: str('Existing text'), new_text: str('Replacement') }, req: ['path', 'old_text', 'new_text'], run: a => {
    const f = safe(a.path), t = fs.readFileSync(f, 'utf8'), n = a.old_text ? t.split(a.old_text).length - 1 : 0;
    if (n !== 1) throw new Error(`old_text occurs ${n} times, it must occur exactly once`);
    fs.writeFileSync(f, t.replace(a.old_text, () => a.new_text)); return 'Edited ' + show(f);
  } },
  delete_file: { description: 'Delete one file.', props: { path: str('File path') }, req: ['path'], run: a => { const f = safe(a.path); fs.unlinkSync(f); return 'Deleted ' + show(f); } },
};

function handle(m) {
  if (m.method === 'initialize') {
    const want = m.params && m.params.protocolVersion;
    return { protocolVersion: VERSIONS.includes(want) ? want : VERSIONS[0], capabilities: { tools: {} }, serverInfo: { name: 'secret-remove', version: '1.0.0' }, instructions: GUIDE };
  }
  if (m.method === 'ping') return {};
  if (m.method === 'tools/list') return { tools: Object.entries(TOOLS).map(([name, t]) => ({ name, description: t.description, inputSchema: { type: 'object', properties: t.props, required: t.req } })) };
  if (m.method === 'tools/call') {
    const { name, arguments: a = {} } = m.params || {}, t = Object.prototype.hasOwnProperty.call(TOOLS, name) && TOOLS[name];
    if (!t) throw Object.assign(new Error('Unknown tool'), { code: -32602 });
    try {
      for (const [k, p] of Object.entries(t.props)) if (a[k] !== undefined ? (p.type === 'string' ? typeof a[k] !== 'string' : !Number.isInteger(a[k])) : t.req.includes(k)) throw new Error('invalid argument: ' + k);
      return { content: [{ type: 'text', text: t.run(a) }] };
    } catch (e) { // lỗi của fs chứa đường dẫn tuyệt đối trên máy
      return { isError: true, content: [{ type: 'text', text: e.code ? `Cannot access path (${e.code})` : e.message }] };
    }
  }
  throw Object.assign(new Error('Method not found'), { code: -32601 });
}
readline.createInterface({ input: process.stdin }).on('line', line => {
  if (!line.trim()) return;
  const send = o => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...o }) + '\n');
  let m; try { m = JSON.parse(line); } catch (e) { return send({ id: null, error: { code: -32700, message: 'Parse error' } }); }
  if (!m || typeof m !== 'object' || m.id === undefined || !m.method) return; // thông báo, không cần trả lời
  try { send({ id: m.id, result: handle(m) }); } catch (e) { send({ id: m.id, error: { code: e.code || -32603, message: e.message } }); }
});

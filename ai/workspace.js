'use strict';
/* Vùng làm việc sạch cho AI.
   source gốc --(lọc)--> workspace (AI thấy) --(người duyệt, khôi phục)--> source gốc
   Bảng khôi phục và bản nền nằm ở ~/.secret-remove, không bao giờ được đưa vào container. */
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const R = require('../engine.js');

const HOME = process.env.SECRET_REMOVE_HOME || path.join(os.homedir(), '.secret-remove');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const TOKEN = /REDACTED_[A-Z_]+_\d+/g;
// Các loại không phải secret: AI được dùng lại placeholder ở chỗ khác mà không bị chặn
const SAFE_TO_REUSE = /^REDACTED_(COMPANY|CUSTOM|COMMENT|STRING|TICKET|HOST|URL|INFRA|ID|UUID|IP|MAC|INTERNAL_PATH|INTERNAL_URL|REPO|USERNAME)_\d+$/;
// File có thể tự chạy lệnh trên máy bạn khi mở project hoặc build
const RUNS_CODE = /(^|\/)(\.vscode|\.idea|\.devcontainer|\.github|\.husky|\.claude|\.codex|\.cursor)\/|(^|\/)(package\.json|\.npmrc|makefile|dockerfile|docker-compose.*|setup\.py|conftest\.py|build\.rs|build\.gradle(\.kts)?|\.mcp\.json|\.envrc|.*\.(ps1|bat|cmd|sh|csproj|props|targets))$/i;

const inside = (parent, child) => { const r = path.relative(parent, child); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };
const real = p => fs.realpathSync.native(p);
const norm = p => (process.platform === 'win32' ? p.toLowerCase() : p);
const stateDir = ws => path.join(HOME, 'workspaces', sha(norm(real(ws))).slice(0, 16));
function loadState(ws) {
  if (!fs.existsSync(ws)) throw new Error('không tìm thấy ' + ws);
  const f = path.join(stateDir(ws), 'state.json');
  if (!fs.existsSync(f)) throw new Error('thư mục này không phải vùng làm việc do tool tạo: ' + ws);
  return JSON.parse(fs.readFileSync(f, 'utf8'));
}
function saveState(ws, st) {
  const d = stateDir(ws), tmp = path.join(d, 'state.tmp');
  fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(st), { mode: 0o600 }); fs.renameSync(tmp, path.join(d, 'state.json'));
}
function put(root, rel, data) { const f = path.join(root, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, data); }

function encodingOf(b) {
  if (b[0] === 0xff && b[1] === 0xfe) return 'utf16le';
  if (b[0] === 0xfe && b[1] === 0xff) return 'khác';
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return 'utf8bom';
  try { new TextDecoder('utf-8', { fatal: true }).decode(b); return 'utf8'; } catch (e) { return 'khác'; }
}
function encode(text, enc) {
  if (enc === 'utf16le') return Buffer.from('\ufeff' + text, 'utf16le');
  return Buffer.from((enc === 'utf8bom' ? '\ufeff' : '') + text, 'utf8');
}

/** Duyệt thư mục, không bao giờ đi theo symlink/junction. */
function walk(root, onFile, onSkip, rel = '') {
  for (const e of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
    const r = rel ? rel + '/' + e.name : e.name;
    if (e.isSymbolicLink()) onSkip(r, 'symlink');
    else if (e.isDirectory()) { if (R.SKIP_DIRS.has(e.name.toLowerCase())) onSkip(r + '/', 'thư mục ' + e.name); else walk(root, onFile, onSkip, r); }
    else if (e.isFile()) onFile(r);
  }
}
function readSource(src) {
  const files = [], skipped = [];
  walk(src, r => {
    const full = path.join(src, r), why = R.skipReason(r, fs.statSync(full).size);
    if (why) return skipped.push([r, why]);
    const bytes = fs.readFileSync(full), text = R.decode(bytes);
    if (text === null) return skipped.push([r, 'file nhị phân']);
    files.push({ path: r, text, hash: sha(bytes), enc: encodingOf(bytes), crlf: /\r\n/.test(text) && !/[^\r]\n/.test(text) });
  }, (r, why) => skipped.push([r, why]));
  return { files, skipped };
}

async function clean(files, settings, map) {
  const res = await R.process(files, { ...settings, seed: map });
  const again = await R.process(res.files.map(f => ({ path: f.path, text: f.text })), settings);
  const paths = new Set(res.files.map(f => norm(f.path)));
  if (paths.size !== res.files.length) throw new Error('hai file trùng tên sau khi lọc');
  return { res, report: { again: again.findings.length, names: R.suggest(res.files), read: R.review(res.files).length } };
}
const entry = (f, text) => ({ src: f.path, srcHash: f.hash, cleanHash: sha(Buffer.from(text, 'utf8')), enc: f.enc, crlf: f.crlf });

async function open(src, ws, settings) {
  if (!fs.existsSync(src) || !fs.statSync(src).isDirectory()) throw new Error('source phải là thư mục: ' + src);
  if (fs.existsSync(ws) && (!fs.statSync(ws).isDirectory() || fs.readdirSync(ws).length)) throw new Error('vùng làm việc phải là thư mục mới hoặc trống: ' + ws);
  src = real(src);
  const existed = fs.existsSync(ws);
  fs.mkdirSync(ws, { recursive: true }); ws = real(ws);
  try {
    if (inside(src, ws) || inside(ws, src)) throw new Error('source và vùng làm việc không được nằm trong nhau');
    if (inside(ws, path.resolve(HOME)) || inside(path.resolve(HOME), ws)) throw new Error('vùng làm việc không được nằm chung với ' + HOME);
    const { files, skipped } = readSource(src), { res, report } = await clean(files, settings, {});
    const st = { ws, src, settings, map: res.map, files: {} };
    fs.rmSync(stateDir(ws), { recursive: true, force: true });
    res.files.forEach((f, i) => { put(ws, f.path, f.text); put(path.join(stateDir(ws), 'base'), f.path, f.text); st.files[f.path] = entry(files[i], f.text); });
    saveState(ws, st);
    return { ws, count: files.length, hidden: res.findings.length, skipped, report };
  } catch (e) { if (!existed) try { fs.rmdirSync(ws); } catch (x) { /* đã có file, để nguyên cho người dùng xem */ } throw e; }
}

/** So sánh workspace với bản nền; không ghi gì. */
function changes(ws) {
  ws = real(ws);
  const st = loadState(ws), seen = new Set(), out = [];
  const count = t => { const c = {}; for (const m of t.matchAll(TOKEN)) c[m[0]] = (c[m[0]] || 0) + 1; return c; };
  walk(ws, r => {
    seen.add(r);
    const b = fs.readFileSync(path.join(ws, r)), old = st.files[r];
    if (old && sha(b) === old.cleanHash) return;
    const c = { path: r, kind: old ? 'sửa' : 'thêm', block: [], warn: [], cleanHash: sha(b) };
    out.push(c);
    const text = R.decode(b);
    if (text === null) { c.block.push('file nhị phân, hãy tự chép nếu cần'); return; }
    const missing = [...new Set((r + '\n' + text).match(TOKEN) || [])].filter(t => !(t in st.map));
    if (missing.length) c.block.push('placeholder lạ do AI tạo ra: ' + missing.slice(0, 3).join(', '));
    const before = count(old ? fs.readFileSync(path.join(stateDir(ws), 'base', r), 'utf8') : ''), now = count(text);
    c.secrets = Object.keys(now).filter(t => now[t] > (before[t] || 0) && t in st.map && !SAFE_TO_REUSE.test(t));
    if (RUNS_CODE.test(r)) c.warn.push('file này có thể tự chạy lệnh trên máy bạn, đọc kỹ');

    const target = old ? old.src : R.restore(r, st.map), full = path.resolve(st.src, target);
    if (!inside(st.src, full) || full === st.src) { c.block.push('đường dẫn ra ngoài source'); return; }
    let dir = path.dirname(full); while (!fs.existsSync(dir)) dir = path.dirname(dir);
    if (!inside(st.src, real(dir))) c.block.push('đường dẫn đi qua symlink ra ngoài source');
    if (/(^|[\\/])\.git([\\/]|$)/i.test(target)) c.block.push('không được ghi vào .git');
    if (old) {
      if (!fs.existsSync(full)) c.block.push('file gốc đã bị xóa');
      else if (fs.lstatSync(full).isSymbolicLink() || sha(fs.readFileSync(full)) !== old.srcHash) c.block.push('file gốc đã thay đổi từ lúc lọc, chạy refresh trước');
      if (old.enc === 'khác') c.block.push('file gốc không phải UTF-8, hãy tự sửa tay');
    } else if (fs.existsSync(full)) c.block.push('source gốc đã có file này');
    let restored = R.restore(text, st.map);
    if (old && old.crlf) restored = restored.replace(/\r?\n/g, '\r\n');
    c.target = target; c.data = encode(restored, old ? old.enc : 'utf8'); c.crlf = old && old.crlf; c.enc = old ? old.enc : 'utf8'; c.bytes = b;
  }, (r, why) => { if (why === 'symlink') out.push({ path: r, kind: 'thêm', block: ['symlink, không bao giờ ghi về'], warn: [] }); });
  for (const r of Object.keys(st.files)) if (!seen.has(r)) out.push({ path: r, kind: 'xóa', block: [], warn: [], target: st.files[r].src });
  // Dấu vân tay của đúng những gì người dùng đã xem
  const digest = sha(JSON.stringify(out.map(c => [c.kind, c.path, c.cleanHash || ''])));
  return { st, ws, list: out, digest };
}

function apply(ws, { allowSecrets = false, allowDelete = false, expect } = {}) {
  const { st, ws: w, list, digest } = changes(ws), done = [], left = [];
  if (expect !== undefined && expect !== digest) throw new Error('AI vừa sửa thêm sau khi bạn xem. Hãy xem lại thay đổi rồi mới ghi');
  const backup = path.join(HOME, 'backups', new Date().toISOString().replace(/[:.]/g, '-'));
  for (const c of list) {
    if (c.kind === 'xóa' && !allowDelete) { left.push([c, 'cần --allow-delete']); continue; }
    if (c.block.length) { left.push([c, c.block.join('; ')]); continue; }
    if (c.secrets && c.secrets.length && !allowSecrets) { left.push([c, 'AI dùng secret ở chỗ mới: ' + c.secrets.slice(0, 3).join(', ') + '; cần --allow-secrets']); continue; }
    const full = path.resolve(st.src, c.target), base = path.join(stateDir(w), 'base');
    if (c.kind === 'xóa') {
      const e = st.files[c.path];
      if (fs.existsSync(full)) {
        if (sha(fs.readFileSync(full)) !== e.srcHash) { left.push([c, 'file gốc đã thay đổi từ lúc lọc']); continue; }
        put(backup, c.target, fs.readFileSync(full)); fs.unlinkSync(full);
      }
      delete st.files[c.path]; fs.rmSync(path.join(base, c.path), { force: true });
    } else {
      if (fs.existsSync(full)) put(backup, c.target, fs.readFileSync(full));
      put(st.src, c.target, c.data);
      put(base, c.path, c.bytes);
      st.files[c.path] = { src: c.target, srcHash: sha(c.data), cleanHash: c.cleanHash, enc: c.enc, crlf: c.crlf };
    }
    done.push(c); saveState(w, st);
  }
  return { done, left, backup: fs.existsSync(backup) ? backup : null };
}

/** Lọc lại source đã đổi; không đè lên phần AI đang sửa dở. */
async function refresh(ws) {
  ws = real(ws);
  const st = loadState(ws), { files, skipped } = readSource(st.src), { res, report } = await clean(files, st.settings, st.map);
  const base = path.join(stateDir(ws), 'base'), updated = [], conflict = [], fresh = new Set(res.files.map(f => f.path));
  st.map = res.map;
  const current = r => { const f = path.join(ws, r); return fs.existsSync(f) ? (fs.lstatSync(f).isFile() ? sha(fs.readFileSync(f)) : 'x') : null; };
  res.files.forEach((f, i) => {
    const e = entry(files[i], f.text), old = st.files[f.path], cur = current(f.path);
    if (old && old.srcHash === e.srcHash && old.cleanHash === e.cleanHash) return;
    if (cur === e.cleanHash) { st.files[f.path] = e; put(base, f.path, f.text); return; }
    if (old ? cur !== old.cleanHash : cur !== null) { conflict.push(f.path); return; }
    put(ws, f.path, f.text); put(base, f.path, f.text); st.files[f.path] = e; updated.push(f.path);
  });
  for (const r of Object.keys(st.files)) if (!fresh.has(r)) {
    if (current(r) === st.files[r].cleanHash) { fs.unlinkSync(path.join(ws, r)); updated.push(r); }
    else if (current(r) !== null) { conflict.push(r); continue; }
    fs.rmSync(path.join(base, r), { force: true }); delete st.files[r];
  }
  saveState(ws, st);
  return { updated, conflict, skipped, report };
}

/** Diff giữa hai bản đã lọc, nên in ra vẫn không lộ secret. */
function diff(ws) {
  const base = path.join(stateDir(ws), 'base');
  const r = spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.safecrlf=false', '-c', 'core.quotepath=false', 'diff', '--no-index', '--no-ext-diff', '--no-textconv', '--no-color', '--', base, real(ws)], { encoding: 'utf8', maxBuffer: 1 << 28 });
  if (r.error) return '(cần cài git để xem diff)';
  // Bỏ ký tự điều khiển để nội dung AI viết không giả được giao diện terminal
  let t = r.stdout;
  // Bỏ phần đường dẫn trên máy, chỉ giữ tên file trong project
  for (const root of [base, real(ws)]) for (const p of [JSON.stringify(root).slice(1, -1), root, root.replace(/\\/g, '/')]) t = t.split(p + '/').join('');
  return t.replace(/\r\n/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '�');
}

/** Các vùng sạch đã tạo và còn tồn tại. */
function list() {
  const dir = path.join(HOME, 'workspaces'), out = [];
  for (const d of fs.existsSync(dir) ? fs.readdirSync(dir) : []) {
    try { const st = JSON.parse(fs.readFileSync(path.join(dir, d, 'state.json'), 'utf8')); if (st.ws && fs.existsSync(st.ws)) out.push({ ws: st.ws, src: st.src, count: Object.keys(st.files).length }); } catch (e) { /* thư mục hỏng, bỏ qua */ }
  }
  return out.sort((a, b) => (a.ws < b.ws ? -1 : 1));
}

module.exports = { list, open, changes, apply, refresh, diff, loadState, inside, real, stateDir };

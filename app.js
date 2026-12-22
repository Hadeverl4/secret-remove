'use strict';
const $ = id => document.getElementById(id);
const OPTION_LABELS = {
  email: 'Email', phone: 'Số điện thoại', ip: 'IP / MAC', host: 'Host nội bộ', user: 'Tên user trong đường dẫn', card: 'Số thẻ',
  person: 'Họ tên, địa chỉ, CCCD, tài khoản...', ids: 'Mã khách hàng, client ID...', infra: 'Host / user / tên database', entropy: 'Chuỗi ngẫu nhiên dài',
  internal: 'Tác giả, copyright, mã ticket, ổ mạng, link nội bộ',
  comments: 'Mọi comment', uuid: 'UUID', url: 'Mọi URL', strict: 'Nghiêm ngặt (che cả chuỗi ngắn có chữ lẫn số)',
  strings: 'Mọi chuỗi chữ trong code (kín nhất, AI khó hiểu hơn)',
};

let tab = 'paste';
// Mỗi tab có dữ liệu, danh sách bỏ che và kết quả riêng
const state = {
  paste: { files: [], ignored: new Map(), result: null },
  folder: { files: [], skipped: [], ignored: new Map(), result: null, current: 0 },
};
let lastMap = {};
let runId = 0;

const status = msg => { $('status').textContent = msg; };
const el = (tag, text) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; return e; };

for (const [key, label] of Object.entries(OPTION_LABELS)) {
  const l = el('label'); l.className = 'opt';
  const c = el('input'); c.type = 'checkbox'; c.checked = Redactor.DEFAULT_OPTIONS[key]; c.dataset.opt = key; c.onchange = () => run();
  l.append(c, ' ' + label); $('opts').append(l);
}
const settings = st => ({
  options: Object.fromEntries([...document.querySelectorAll('[data-opt]')].map(c => [c.dataset.opt, c.checked])),
  company: $('company').value.split('\n'),
  custom: $('custom').value.split('\n'),
  keys: $('keys').value.split('\n'),
  allow: $('allow').value.split('\n'),
  ignore: [...st.ignored.keys()],
});

// ------------------------------------------------------------ Quét
async function run() {
  if (!state[tab]) return;
  const which = tab, st = state[which], id = ++runId;
  // Trong lúc quét lại không cho lấy kết quả cũ
  st.result = null; setReady(false);
  if (which === 'paste') st.files = $('input').value ? [{ path: '', text: $('input').value }] : [];
  if (!st.files.length) { render(); status(''); return; }
  status('Đang quét...');
  try {
    const result = await Redactor.process(st.files, settings(st), (i, n) => { if (id === runId) status(`Đang quét... ${Math.round(i / n * 100)}%`); });
    if (id !== runId) return;
    // Quét lại chính bản sạch và tìm những gì con người còn phải đọc
    status('Đang kiểm tra lại bản sạch...');
    const again = await Redactor.process(result.files.map(f => ({ path: f.path, text: f.text })), settings(st));
    if (id !== runId) return;
    result.check = { again: again.findings, names: Redactor.suggest(result.files), read: Redactor.review(result.files) };
    st.result = result; lastMap = result.map;
    status(result.findings.length ? '' : 'Không tìm thấy gì cần che. Vẫn nên tự đọc lại trước khi gửi.');
    render(); setReady(true);
  } catch (e) { if (id === runId) { render(); status('Lỗi khi quét: ' + e.message); } }
}
function setReady(ok) { for (const b of ['copyPaste', 'zip', 'copyAll']) $(b).disabled = !ok; }
let timer;
const runSoon = () => { setReady(false); clearTimeout(timer); timer = setTimeout(run, 250); };

// ------------------------------------------------------------ Hiển thị
function renderText(target, file) {
  const LIMIT = 300000; let used = 0;
  target.replaceChildren();
  for (const s of file ? file.segments : []) {
    if (used > LIMIT) { target.append('\n... (chỉ rút gọn phần xem trước, bản xuất vẫn đầy đủ)'); break; }
    target.append(s.f ? el('mark', s.t) : s.t.slice(0, LIMIT)); used += s.t.length;
  }
}
const masked = v => v.length <= 8 ? '•'.repeat(v.length) : v.slice(0, 3) + '•••' + ` (${v.length} ký tự)`;

function render() {
  const st = state[tab], res = st && st.result;
  if (tab === 'paste') renderText($('output'), res && res.files[0]);
  if (tab === 'folder') renderFolder(st);
  renderCheck(st, res);
  $('findings').hidden = !(res && (res.findings.length || st.ignored.size));
  if ($('findings').hidden) return;
  $('findCount').textContent = `${res.findings.length} giá trị đã che`;
  const show = $('reveal').checked, rows = [];
  const row = (f, on) => {
    const tr = el('tr'), c = el('input'); c.type = 'checkbox'; c.checked = on;
    c.setAttribute('aria-label', 'Che ' + f.placeholder);
    c.onchange = () => { if (c.checked) st.ignored.delete(f.value); else st.ignored.set(f.value, f); run(); };
    const td = el('td'); td.append(c); tr.append(td);
    const code = el('td'); code.append(el('code', on ? f.placeholder : 'giữ nguyên')); tr.append(code);
    const val = el('td'); val.append(el('code', show ? f.value.slice(0, 300) : masked(f.value))); tr.append(val);
    const names = f.files.filter(Boolean);
    tr.append(el('td', on ? f.count : ''), el('td', names.slice(0, 3).join(', ') + (names.length > 3 ? ` +${names.length - 3}` : '')));
    rows.push(tr);
  };
  for (const f of st.ignored.values()) row(f, false);
  for (const f of res.findings.slice(0, 1000)) row(f, true);
  if (res.findings.length > 1000) { const tr = el('tr'), td = el('td', `... và ${res.findings.length - 1000} giá trị khác (vẫn được che)`); td.colSpan = 5; tr.append(td); rows.push(tr); }
  $('rows').replaceChildren(...rows);
}

function renderCheck(st, res) {
  $('check').hidden = !res;
  if (!res) return;
  const { again, names, read } = res.check, items = [];
  const item = (ok, text) => { const li = el('li', (ok ? 'Đạt: ' : 'Cần xem: ') + text); li.className = ok ? 'ok' : 'warn'; items.push(li); };
  item(!again.length, again.length ? `quét lại bản sạch vẫn thấy ${again.length} giá trị nghi ngờ (${again.slice(0, 5).map(f => f.value.slice(0, 40)).join(', ')})` : 'quét lại bản sạch không còn thấy secret');
  const named = $('company').value.trim();
  item(!!named, named ? 'đã khai báo tên công ty' : 'chưa khai báo tên công ty trong phần Tùy chọn');
  item(!names.length, names.length ? `${names.length} tên có thể là nội bộ, bấm để che:` : 'không còn tên nào nghi là nội bộ');
  if (names.length) {
    const box = el('div'); box.className = 'chips';
    for (const n of names) {
      const b = el('button', '+ ' + n.name); b.title = `${n.why}, ${n.count} lần${n.path ? ', ' + n.path : ''}`;
      b.onclick = () => { $('company').value = ($('company').value.trimEnd() + '\n' + n.name).trimStart(); run(); };
      box.append(b);
    }
    items[items.length - 1].append(box);
  }
  if (st.ignored.size) item(false, `${st.ignored.size} giá trị bạn đã chọn giữ nguyên`);
  item(!read.length, read.length ? `${read.length}${read.length >= 500 ? '+' : ''} đoạn nên đọc bằng mắt (domain lạ, chữ tiếng Việt)` : 'không còn domain lạ hay chữ tiếng Việt');
  if (read.length) {
    const d = el('details'), p = el('pre', read.map(r => `${r.path ? r.path + ': ' : ''}${r.text}`).join('\n'));
    d.append(el('summary', 'Xem danh sách'), p); items[items.length - 1].append(d);
  }
  $('checkList').replaceChildren(...items);
}

function renderFolder(st) {
  $('folderResult').hidden = !(st.files.length || st.skipped.length);
  $('skippedBox').hidden = !st.skipped.length;
  $('skippedCount').textContent = `${st.skipped.length} mục bị bỏ qua (không có trong bản xuất)`;
  $('skipped').textContent = st.skipped.map(([p, why]) => `${p}  -  ${why}`).join('\n');
  const files = st.result ? st.result.files : [];
  $('fileCount').textContent = `${files.length} file`;
  const order = files.map((f, i) => ({ f, i, n: f.segments.filter(s => s.f).length })).sort((a, b) => b.n - a.n || a.f.path.localeCompare(b.f.path));
  if (!files[st.current]) st.current = order.length ? order[0].i : 0;
  const select = (i, btn) => {
    st.current = i;
    for (const b of $('fileList').children) b.removeAttribute('aria-current');
    btn.setAttribute('aria-current', 'true');
    $('previewName').textContent = files[i].path; renderText($('preview'), files[i]);
  };
  $('fileList').replaceChildren(); renderText($('preview'), null);
  for (const { f, i, n } of order) {
    const b = el('button'); b.append(el('span', f.path), el('span', n || '')); b.onclick = () => select(i, b);
    $('fileList').append(b);
    if (i === st.current) select(i, b);
  }
}

// ------------------------------------------------------------ Đọc file
async function loadEntries(list, preSkipped = []) {
  const st = state.folder;
  ++runId; st.files = []; st.skipped = preSkipped; st.ignored.clear(); st.result = null; st.current = -1; setReady(false);
  const dirs = new Set();
  for (let i = 0; i < list.length; i++) {
    if (i % 50 === 0) status(`Đang đọc file ${i}/${list.length}...`);
    const { path, file } = list[i], why = Redactor.skipReason(path, file.size);
    if (why) {
      // Gộp cả thư mục bị bỏ qua thành một dòng
      const parts = path.split('/'), k = parts.slice(0, -1).findIndex(p => Redactor.SKIP_DIRS.has(p.toLowerCase()));
      const key = k >= 0 ? parts.slice(0, k + 1).join('/') + '/' : path;
      if (!dirs.has(key)) { dirs.add(key); st.skipped.push([key, why]); }
      continue;
    }
    try {
      const text = Redactor.decode(new Uint8Array(await file.arrayBuffer()));
      if (text === null) st.skipped.push([path, 'file nhị phân']); else st.files.push({ path, text });
    } catch (e) { st.skipped.push([path, 'không đọc được']); }
  }
  render(); await run();
}
async function walkEntry(entry, out, skipped) {
  const path = entry.fullPath.replace(/^\//, '');
  if (entry.isFile) {
    try { out.push({ path, file: await new Promise((ok, no) => entry.file(ok, no)) }); } catch (e) { skipped.push([path, 'không đọc được']); }
    return;
  }
  if (Redactor.SKIP_DIRS.has(entry.name.toLowerCase())) { skipped.push([path + '/', 'thư mục ' + entry.name]); return; }
  const reader = entry.createReader();
  for (;;) { // readEntries trả tối đa 100 mục mỗi lần
    const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
    if (!batch.length) break;
    for (const e of batch) await walkEntry(e, out, skipped);
  }
}
const fromInput = input => { const l = [...input.files].map(file => ({ path: file.webkitRelativePath || file.name, file })); input.value = ''; if (l.length) loadEntries(l); };
$('pickDir').onclick = () => $('dirInput').click();
$('pickFiles').onclick = () => $('fileInput').click();
$('dirInput').onchange = e => fromInput(e.target);
$('fileInput').onchange = e => fromInput(e.target);
// Thả trượt ra ngoài khung cũng không để trình duyệt mở file
addEventListener('dragover', e => { e.preventDefault(); $('drop').classList.toggle('over', $('drop').contains(e.target)); });
addEventListener('drop', async e => {
  if (!e.dataTransfer.files.length) return;
  e.preventDefault(); $('drop').classList.remove('over');
  const entries = [...e.dataTransfer.items].map(i => i.webkitGetAsEntry()).filter(Boolean), out = [], skipped = [];
  showTab('folder'); status('Đang đọc thư mục...');
  try { for (const en of entries) await walkEntry(en, out, skipped); await loadEntries(out, skipped); }
  catch (err) { status('Không đọc được thư mục: ' + err.message); }
});

// ------------------------------------------------------------ Xuất
async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); }
  catch (e) {
    const t = el('textarea', text); document.body.append(t); t.select();
    const ok = document.execCommand('copy'); t.remove();
    if (!ok) { status('Trình duyệt không cho copy. Hãy bôi đen và nhấn Ctrl+C.'); return false; }
  }
  status(done); return true;
}
const CRC = Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
/** ZIP không nén, tên file UTF-8. */
function makeZip(files) {
  const enc = new TextEncoder(), parts = [], central = []; let offset = 0, centralSize = 0;
  for (const f of files) {
    const name = enc.encode(f.path), data = enc.encode(f.text);
    let crc = 0xffffffff; for (const b of data) crc = CRC[(crc ^ b) & 255] ^ (crc >>> 8); crc = (crc ^ 0xffffffff) >>> 0;
    const head = (sig, extra) => {
      const h = new DataView(new ArrayBuffer(extra ? 46 : 30)); let p = 0;
      const u16 = v => { h.setUint16(p, v, true); p += 2; }, u32 = v => { h.setUint32(p, v, true); p += 4; };
      u32(sig); if (extra) u16(20); u16(20); u16(0x0800); u16(0); u16(0); u16(0x21); u32(crc); u32(data.length); u32(data.length); u16(name.length); u16(0);
      if (extra) { u16(0); u16(0); u16(0); u32(0); u32(offset); }
      return h.buffer;
    };
    central.push(head(0x02014b50, true), name); centralSize += 46 + name.length;
    parts.push(head(0x04034b50, false), name, data); offset += 30 + name.length + data.length;
  }
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
  end.setUint32(12, centralSize, true); end.setUint32(16, offset, true);
  return new Blob([...parts, ...central, end.buffer], { type: 'application/zip' });
}
$('zip').onclick = () => {
  const files = state.folder.result.files;
  if (files.length > 65535) return status('Quá 65.535 file, hãy dùng cli.js.');
  const a = el('a'); a.href = URL.createObjectURL(makeZip(files)); a.download = 'clean-source.zip'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  status('Đã tạo clean-source.zip.');
};
$('copyAll').onclick = () => copy(state.folder.result.files.map(f => `===== ${f.path} =====\n${f.text}`).join('\n\n'), 'Đã copy tất cả file.');
$('copyPaste').onclick = () => copy(state.paste.result.files[0].text, 'Đã copy bản sạch.');
$('copyRestored').onclick = () => copy($('restored').value, 'Đã copy bản khôi phục. Bản này có secret thật, đừng gửi lại cho AI.');
$('clearPaste').onclick = () => { $('input').value = ''; state.paste.ignored.clear(); run(); };

// ------------------------------------------------------------ Khôi phục & tab
function restore() {
  $('restored').value = Redactor.restore($('aiText').value, lastMap);
  const unknown = new Set((($('restored').value.match(/REDACTED_[A-Z_]+_\d+/g)) || []));
  status(unknown.size ? `Không có giá trị gốc cho: ${[...unknown].slice(0, 5).join(', ')}` : '');
}
function showTab(name) {
  clearTimeout(timer); ++runId; tab = name;
  for (const b of document.querySelectorAll('[data-tab]')) b.setAttribute('aria-selected', b.dataset.tab === name);
  for (const p of document.querySelectorAll('[data-panel]')) p.hidden = p.dataset.panel !== name;
  $('settings').hidden = name === 'restore';
  status('');
  if (name === 'restore') { $('findings').hidden = true; $('check').hidden = true; restore(); }
  else if (name === 'ai') { $('findings').hidden = true; $('check').hidden = true; window.aiTabShown(); }
  else run();
}
for (const b of document.querySelectorAll('[data-tab]')) b.onclick = () => showTab(b.dataset.tab);
// ------------------------------------------------------------ Hồ sơ công ty
const LISTS = ['company', 'custom', 'keys', 'allow'];
const setOptions = o => { for (const c of document.querySelectorAll('[data-opt]')) if (typeof o[c.dataset.opt] === 'boolean') c.checked = o[c.dataset.opt]; };
$('maxLevel').onclick = () => { setOptions({ ...Redactor.DEFAULT_OPTIONS, ...Redactor.MAX_LEVEL }); run(); };
$('normalLevel').onclick = () => { setOptions(Redactor.DEFAULT_OPTIONS); run(); };
$('saveProfile').onclick = () => {
  const p = { options: settings({ ignored: new Map() }).options };
  for (const k of LISTS) p[k] = $(k).value.split('\n').map(x => x.trim()).filter(Boolean);
  const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(p, null, 2)], { type: 'application/json' })); a.download = 'ho-so-cong-ty.json'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  status('Đã lưu ho-so-cong-ty.json. File này chứa tên nội bộ, đừng gửi cho AI.');
};
$('loadProfile').onclick = () => $('profileInput').click();
$('profileInput').onchange = async e => {
  const file = e.target.files[0]; e.target.value = '';
  if (!file) return;
  try {
    const p = JSON.parse((await file.text()).replace(/^\uFEFF/, ''));
    if (!LISTS.some(k => Array.isArray(p[k]))) throw new Error('không phải file hồ sơ');
    for (const k of LISTS) $(k).value = (Array.isArray(p[k]) ? p[k] : []).join('\n');
    setOptions(p.options || {}); await run();
  } catch (err) { status('Không nạp được hồ sơ: ' + err.message); }
};
$('input').oninput = runSoon; for (const id of ['company', 'custom', 'keys', 'allow']) $(id).oninput = runSoon; $('aiText').oninput = restore; $('reveal').onchange = render;
setReady(false);

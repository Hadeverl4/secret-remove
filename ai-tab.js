'use strict';
// Tab "Làm việc với AI": chỉ có tác dụng trong SecretRemove.exe, nơi có window.ipc
(() => {
  const native = !!window.ipc, waiting = new Map();
  let seq = 0, busy = false, digest = null, spaces = [], loaded = false;
  window.__srReply = (id, text) => { const f = waiting.get(id); waiting.delete(id); if (f) f(text); };
  const send = (verb, ...args) => new Promise(done => { const id = String(++seq); waiting.set(id, done); window.ipc.postMessage([id, verb, ...args].join('\u001f')); });
  async function api(verb, body) {
    let r; try { r = JSON.parse(await send('api', JSON.stringify({ verb, ...body }))); } catch (e) { throw new Error('không đọc được kết quả'); }
    if (!r.ok) throw new Error(r.error);
    return r;
  }
  async function native1(verb, ...args) { const r = JSON.parse(await send(verb, ...args)); if (!r.ok) throw new Error(r.error); return r; }
  const current = () => $('aiList').value;
  const inPanel = '#aiMain button, #aiMain select, #aiMain input';

  /** Chạy một việc, khóa nút trong lúc chờ và báo lỗi ở dòng trạng thái. */
  async function task(message, fn) {
    if (busy) return;
    busy = true; status(message);
    for (const b of document.querySelectorAll(inPanel)) b.disabled = true;
    try { status((await fn()) || ''); } catch (e) { status('Lỗi: ' + e.message); }
    busy = false; sync();
  }
  function sync() {
    if (busy) return;
    for (const b of document.querySelectorAll(inPanel)) b.disabled = false;
    const none = !current();
    for (const b of document.querySelectorAll('[data-run], #aiExplore, #aiRefresh, #aiMcp, #aiStatus')) b.disabled = none;
    $('aiList').disabled = none;
    $('aiApply').disabled = !digest || !$('aiRead').checked;
    const w = spaces.find(s => s.ws === current());
    $('aiSource').textContent = w ? `Source gốc: ${w.src} (${w.count} file)` : 'Chưa có vùng sạch nào. Hãy tạo mới ở trên.';
  }
  function clearReview() { digest = null; $('aiConfig').hidden = true; $('aiReview').hidden = true; $('aiRead').checked = $('aiSecrets').checked = $('aiDelete').checked = false; }
  const note = (box, text, warn) => { const li = el('li', text); if (warn) li.className = 'warn'; $(box).append(li); };

  async function reload(select) {
    const keep = select || current();
    spaces = (await api('list')).list;
    $('aiList').replaceChildren(...spaces.map(s => { const o = el('option', s.ws); o.value = s.ws; return o; }));
    if (spaces.some(s => s.ws === keep)) $('aiList').value = keep;
    if (!spaces.length) $('aiNew').open = true;
  }
  async function check() {
    const c = await api('check');
    $('aiCheck').textContent = c.docker === 'ok' ? 'Docker đang chạy.' + (c.image ? '' : ' Lần mở AI đầu tiên sẽ tải khoảng 1,6 GB.')
      : c.docker === 'missing' ? 'Chưa cài Docker Desktop. Vẫn tạo và duyệt được vùng sạch, nhưng chưa mở được AI có cách ly.'
        : 'Docker chưa chạy. Hãy mở Docker Desktop trước khi mở AI.';
  }
  function reportOf(r) {
    $('aiReport').replaceChildren();
    if (r.again) note('aiReport', `Cần xem: quét lại vẫn thấy ${r.again} giá trị nghi ngờ`, true);
    if (r.names.length) note('aiReport', 'Cần xem: có thể là tên nội bộ chưa che: ' + r.names.join(', '), true);
    if (r.read) note('aiReport', `Cần xem: còn ${r.read} đoạn chữ tiếng Việt hoặc domain lạ`, true);
    if (r.company === false) note('aiReport', 'Cần xem: chưa khai báo tên công ty trong phần Tùy chọn', true);
    for (const c of r.conflict || []) note('aiReport', `Xung đột: ${c}, cả bạn và AI cùng sửa nên giữ bản của AI`, true);
    note('aiReport', `${r.skipped} mục không đưa cho AI (file khóa, nhị phân, .git...)`);
  }
  function showDiff(text, cut) {
    const box = $('aiDiff'); box.replaceChildren();
    for (const line of text.split('\n')) {
      const s = el('span', line + '\n');
      if (/^\+(?!\+\+ )/.test(line)) s.className = 'add'; else if (/^-(?!-- )/.test(line)) s.className = 'del';
      box.append(s);
    }
    if (cut) box.append('... (quá dài, phần còn lại hãy xem bằng lệnh status)');
  }

  window.aiTabShown = () => {
    $('aiMissing').hidden = native; $('aiMain').hidden = !native;
    if (!native) return;
    if (loaded) { check().catch(() => {}); return sync(); }
    loaded = true;
    task('Đang kiểm tra...', async () => { await check(); await reload(); $('aiWs').value = (await api('suggest')).ws; });
  };
  if (!native) return;

  $('aiPick').onclick = () => task('', async () => { const r = await native1('pick'); if (r.path) $('aiSrc').value = r.path; });
  $('aiOpen').onclick = () => task('Đang lọc source...', async () => {
    const r = await api('open', { src: $('aiSrc').value, ws: $('aiWs').value, max: $('aiMax').checked, settings: settings({ ignored: new Map() }) });
    await reload(r.ws); clearReview(); reportOf(r); $('aiNew').open = false; $('aiWs').value = (await api('suggest')).ws;
    return `Đã tạo ${r.ws}: ${r.count} file, che ${r.hidden} giá trị. Hãy đọc lướt trước khi mở AI.`;
  });
  $('aiList').onchange = () => { clearReview(); $('aiReport').replaceChildren(); status(''); sync(); };
  $('aiExplore').onclick = () => task('', () => native1('explore', current()).then(() => ''));
  $('aiRefresh').onclick = () => task('Đang lọc lại...', async () => { const r = await api('refresh', { ws: current() }); clearReview(); reportOf(r); await reload(); return `Đã cập nhật ${r.updated} file.`; });
  for (const b of document.querySelectorAll('[data-run]')) b.onclick = () => task('Đang mở...', async () => { await native1('terminal', current(), b.dataset.run); return 'Đã mở cửa sổ riêng.'; });
  $('aiMcp').onclick = () => task('Đang chuẩn bị, lần đầu có thể mất vài phút...', async () => { const r = await api('mcp', { ws: current() }); $('aiConfig').textContent = r.config; $('aiConfig').hidden = false; return (await copy(r.config, '')) ? 'Đã copy cấu hình MCP. Dán vào phần cấu hình MCP của app AI.' : 'Hãy bôi đen cấu hình bên dưới và nhấn Ctrl+C.'; });
  $('aiStop').onclick = () => task('Đang dừng...', async () => `Đã dừng ${(await api('stop')).stopped} container.`);
  $('aiStatus').onclick = () => task('Đang so sánh...', async () => {
    clearReview();
    const r = await api('status', { ws: current() });
    if (!r.list.length) return 'AI chưa sửa gì.';
    $('aiChanges').replaceChildren();
    for (const c of r.list) {
      note('aiChanges', `${c.kind}: ${c.path}`);
      for (const b of c.block) note('aiChanges', 'Bị chặn: ' + b, true);
      for (const w of c.warn) note('aiChanges', 'Chú ý: ' + w, true);
      if (c.secrets.length) note('aiChanges', 'Chú ý: AI dùng secret ở chỗ mới: ' + c.secrets.join(', '), true);
    }
    $('aiSecretsBox').hidden = !r.list.some(c => c.secrets.length); $('aiDeleteBox').hidden = !r.list.some(c => c.kind === 'xóa');
    showDiff(r.diff, r.cut); $('aiReview').hidden = false; digest = r.digest;
    return `AI đã thay đổi ${r.list.length} file.`;
  });
  $('aiRead').onchange = sync;
  $('aiApply').onclick = () => task('Đang ghi...', async () => {
    const r = await api('apply', { ws: current(), digest, allowSecrets: $('aiSecrets').checked, allowDelete: $('aiDelete').checked });
    clearReview(); $('aiReport').replaceChildren();
    for (const c of r.left) note('aiReport', `Chưa ghi ${c.path}: ${c.why.replace('cần --allow-secrets', 'nếu đồng ý, hãy chọn ô Cho AI dùng secret ở chỗ mới').replace('cần --allow-delete', 'nếu đồng ý, hãy chọn ô Cho xóa file')}`, true);
    if (r.backup) note('aiReport', 'Bản cũ được lưu ở ' + r.backup);
    return `Đã ghi ${r.done.length} file về source gốc.`;
  });
})();

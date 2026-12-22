#!/usr/bin/env node
'use strict';
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const W = require('./workspace.js'), R = require('../engine.js');
const IMAGE = 'secret-remove-ai', NET = 'secret-remove-net', PROXY = 'secret-remove-proxy';
const HELP = `Cho AI làm việc trên bản đã lọc, cách ly bằng Docker

  node ai/ai.js open <source> <vùng-sạch> [--profile ho-so.json]   Tạo vùng sạch
  node ai/ai.js run <vùng-sạch> claude|codex|bash                  Chạy AI trong container
  node ai/ai.js run <vùng-sạch> editor                             Container cho VS Code / Cursor gắn vào
  node ai/ai.js mcp <vùng-sạch>                                    In cấu hình MCP để dán vào app AI
  node ai/ai.js status <vùng-sạch>                                 Xem AI đã sửa gì (diff đã lọc)
  node ai/ai.js apply <vùng-sạch> --yes                            Ghi thay đổi về source gốc
        [--allow-secrets] [--allow-delete]
  node ai/ai.js refresh <vùng-sạch>                                Lọc lại khi source gốc thay đổi

Chỉ người dùng mới chạy open, apply, refresh. Đừng để AI chạy các lệnh này.`;
/** Cửa sổ do exe mở sẽ biến mất khi lệnh xong, nên chờ người dùng đọc đã. */
function pause() {
  if (!process.env.SECRET_REMOVE_PAUSE || !process.stdin.isTTY) return;
  console.log('\nNhấn Enter để đóng cửa sổ này.');
  try { fs.readSync(0, Buffer.alloc(16)); } catch (e) { /* cửa sổ đã đóng */ }
}
const fail = m => { console.error('Lỗi: ' + m); pause(); process.exit(2); };
const docker = (args, opt = {}) => { const r = spawnSync('docker', args, { stdio: 'inherit', ...opt }); if (r.error) fail('không chạy được docker. Hãy mở Docker Desktop.'); return r; };
const quiet = args => docker(args, { stdio: 'pipe', encoding: 'utf8' });

function mount(ws) {
  ws = W.real(ws); W.loadState(ws); // chỉ nhận thư mục do tool tạo, để không lỡ đưa source gốc vào container
  if (/[,"]/.test(ws)) fail('đường dẫn vùng sạch không được có dấu phẩy hoặc dấu nháy');
  return ['--mount', `type=bind,source=${ws},target=/workspace`];
}
// Sandbox riêng của Codex cần quyền tạo namespace mà container này đã khóa; container chính là sandbox.
// Codex vẫn hỏi duyệt lệnh như mặc định.
const CODEX = ['-c', 'sandbox_mode="danger-full-access"'];
const HARDEN = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '1024'];
const mcpArgs = ws => ['run', '-i', '--rm', '--network', 'none', '--read-only', ...HARDEN, ...mount(ws), IMAGE, 'node', '/app/mcp.js', '/workspace'];
function build() {
  if (quiet(['info']).status !== 0) fail('Docker chưa chạy. Hãy mở Docker Desktop.');
  const first = quiet(['image', 'inspect', IMAGE]).status !== 0;
  if (first) console.error('Lần đầu: đang tải và build image khoảng 1,6 GB, có thể mất vài phút...');
  if (docker(['build', ...(first ? [] : ['-q']), '--provenance=false', '-t', IMAGE, __dirname], { stdio: ['ignore', 'ignore', 'inherit'] }).status !== 0) fail('không build được image');
}
function network() {
  if (quiet(['network', 'inspect', NET]).status !== 0) docker(['network', 'create', '--internal', NET], { stdio: 'ignore' });
  if (quiet(['network', 'inspect', NET, '--format', '{{.Internal}}']).stdout.trim() !== 'true') fail(`mạng ${NET} không phải mạng cách ly, hãy xóa nó rồi chạy lại`);
  // Dùng lại proxy đang chạy nếu cùng phiên bản, để không làm rớt mạng của phiên AI khác
  const run = quiet(['inspect', PROXY, '--format', `{{.State.Running}} {{.Image}} {{if index .NetworkSettings.Networks "${NET}"}}ok{{end}}`]).stdout.trim();
  if (run === `true ${quiet(['image', 'inspect', IMAGE, '--format', '{{.Id}}']).stdout.trim()} ok`) return;
  quiet(['rm', '-f', PROXY]);
  const ok = quiet(['run', '-d', '--name', PROXY, '--read-only', ...HARDEN, IMAGE, 'node', '/app/proxy.js']).status === 0 && quiet(['network', 'connect', NET, PROXY]).status === 0;
  if (!ok) fail('không khởi động được proxy');
}
function report({ report: r, skipped }) {
  console.log(`  ${skipped.length} mục không đưa cho AI (file khóa, nhị phân, .git...)`);
  if (r.again) console.log(`  CẦN XEM: quét lại vẫn thấy ${r.again} giá trị nghi ngờ`);
  if (r.names.length) console.log('  CẦN XEM: có thể là tên nội bộ chưa che: ' + r.names.slice(0, 20).map(n => n.name).join(', '));
  if (r.read) console.log(`  CẦN XEM: ${r.read} đoạn chữ tiếng Việt hoặc domain lạ còn lại`);
}
function listChanges(list) {
  for (const c of list) {
    console.log(`  ${c.kind}  ${c.path}`);
    for (const b of c.block) console.log('        BỊ CHẶN: ' + b);
    for (const w of c.warn) console.log('        CHÚ Ý: ' + w);
    if (c.secrets && c.secrets.length) console.log('        CHÚ Ý: AI dùng secret ở chỗ mới: ' + c.secrets.join(', '));
  }
}

(async () => {
  const args = process.argv.slice(2), pos = [], flag = {}, settings = { options: { ...R.MAX_LEVEL }, company: [], custom: [], keys: [], allow: [] };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--profile') {
      if (!args[i + 1]) fail('thiếu file hồ sơ');
      const p = JSON.parse(fs.readFileSync(args[++i], 'utf8').replace(/^\uFEFF/, ''));
      for (const k of ['company', 'custom', 'keys', 'allow']) if (Array.isArray(p[k])) settings[k] = p[k];
      Object.assign(settings.options, p.options);
    } else if (['--yes', '--allow-secrets', '--allow-delete'].includes(args[i])) flag[args[i]] = true;
    else if (args[i].startsWith('-') && !(pos[0] === 'run' && pos.length > 2)) { if (/^(-h|--help)$/.test(args[i])) return console.log(HELP); fail('không hiểu tùy chọn ' + args[i]); }
    else pos.push(args[i]);
  }
  const [cmd, a, b, ...rest] = pos;
  if (!cmd || !a) return console.log(HELP);
  if (cmd === 'open') {
    if (!b) fail('thiếu vùng sạch');
    const r = await W.open(a, b, settings);
    console.log(`Đã tạo ${r.ws}: ${r.count} file, che ${r.hidden} giá trị.`); report(r);
    if (!settings.company.length) console.log('  CẦN XEM: chưa khai báo tên công ty, hãy dùng --profile');
    console.log(`  LƯU Ý: AI thấy được đường dẫn "${r.ws}". Nếu có tên người, công ty hay dự án trong đó, hãy tạo lại ở chỗ như C:\\ai\\du-an-1`);
    console.log('Hãy đọc lướt vùng sạch trước khi chạy AI.');
  } else if (cmd === 'refresh') {
    const r = await W.refresh(a);
    console.log(`Cập nhật ${r.updated.length} file.`); report(r);
    for (const c of r.conflict) console.log(`  XUNG ĐỘT: ${c} (cả bạn và AI cùng sửa, giữ bản của AI)`);
  } else if (cmd === 'status') {
    const { list } = W.changes(a);
    if (!list.length) return console.log('AI chưa sửa gì.');
    console.log(W.diff(a)); listChanges(list);
  } else if (cmd === 'apply') {
    const { list } = W.changes(a);
    if (!list.length) return console.log('Không có gì để ghi.');
    if (!flag['--yes']) { listChanges(list); return console.log('Chưa ghi gì. Xem kỹ bằng lệnh status, rồi chạy lại với --yes.'); }
    const r = W.apply(a, { allowSecrets: flag['--allow-secrets'], allowDelete: flag['--allow-delete'] });
    console.log(`Đã ghi ${r.done.length} file về source gốc.`); listChanges(r.done);
    for (const [c, why] of r.left) console.log(`  CHƯA GHI ${c.path}: ${why}`);
    if (r.backup) console.log('Bản cũ được lưu ở ' + r.backup);
    if (r.left.length) process.exitCode = 1;
  } else if (cmd === 'run') {
    if (!['claude', 'codex', 'bash', 'editor'].includes(b)) fail('chọn claude, codex, bash hoặc editor');
    const m = mount(a); build(); network();
    const proxy = `http://${PROXY}:3128`, env = ['HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy'].flatMap(k => ['-e', `${k}=${proxy}`]);
    const common = ['--rm', '--network', NET, ...HARDEN, ...env, ...m, '--mount', 'type=volume,source=secret-remove-home,target=/home/node'];
    if (b === 'editor') {
      docker(['rm', '-f', 'secret-remove-editor'], { stdio: 'ignore' });
      if (docker(['run', '-d', '--name', 'secret-remove-editor', ...common, IMAGE, 'sleep', 'infinity'], { stdio: 'ignore' }).status) fail('không chạy được container');
      console.log('Trong VS Code / Cursor: Dev Containers: Attach to Running Container > secret-remove-editor, rồi mở /workspace.\nTắt bằng: docker rm -f secret-remove-editor');
    } else process.exitCode = docker(['run', process.stdin.isTTY ? '-it' : '-i', ...common, IMAGE, b, ...(b === 'codex' ? CODEX : []), ...rest]).status;
  } else if (cmd === 'mcp') {
    const argv = mcpArgs(a); build();
    console.log(JSON.stringify({ mcpServers: { 'secret-remove': { command: 'docker', args: argv } } }, null, 2));
  } else fail('không hiểu lệnh ' + cmd);
  if (cmd === 'run') pause();
})().catch(e => fail(e.message));

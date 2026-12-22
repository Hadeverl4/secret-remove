#!/usr/bin/env node
'use strict';
const fs = require('fs'), path = require('path');
const R = require('./engine.js');

const HELP = `Secret Remove - che secret trước khi gửi code cho AI (offline)

  node cli.js <file|thư mục> -o <đích>    Tạo bản sạch (không sửa bản gốc)
  node cli.js - < input.txt               Đọc stdin, in bản sạch ra stdout
  node cli.js <file|thư mục> --check      Chỉ kiểm tra; mã thoát 1 nếu có secret
  node cli.js restore <file> --map <map>  In lại nội dung với secret thật

Tùy chọn:
  --company "A,B"    Tên công ty, sản phẩm, đối tác, nhân viên; tự nhận mọi cách viết
  --profile <f.json> Nạp hồ sơ công ty đã lưu từ giao diện
  --max              Mức tối đa: che thêm comment, URL, UUID, chuỗi ngắn có chữ lẫn số
  --hide "a,KH*"     Che thêm từ riêng; * là phần bất kỳ, /.../ là regex
  --hide-file <f>    Như trên, mỗi dòng một luật (dùng khi regex có dấu phẩy)
  --key "a,b"        Che giá trị của các tên biến này
  --ignore "a,b*"    Không che các giá trị này
  --no-email --no-ip --no-phone --no-host --no-user --no-card --no-entropy
  --no-person --no-ids --no-infra --no-internal   Tắt từng loại
  --uuid --url --strict --comments --strings      Bật thêm loại mặc định tắt
  --map <file.json>  Lưu bảng khôi phục (CHỨA SECRET THẬT, đừng gửi đi)`;

function fail(msg) { console.error('Lỗi: ' + msg); process.exit(2); }

function walk(root, rel, files, skipped) {
  for (const e of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
    const r = rel ? rel + '/' + e.name : e.name;
    if (e.isSymbolicLink()) skipped.push([r, 'symlink']);
    else if (e.isDirectory()) {
      if (R.SKIP_DIRS.has(e.name.toLowerCase())) skipped.push([r + '/', 'thư mục ' + e.name]);
      else walk(root, r, files, skipped);
    } else if (e.isFile()) load(path.join(root, r), r, files, skipped);
  }
}
function load(full, rel, files, skipped) {
  const why = R.skipReason(rel, fs.statSync(full).size);
  if (why) return skipped.push([rel, why]);
  const text = R.decode(fs.readFileSync(full));
  if (text === null) skipped.push([rel, 'file nhị phân']);
  else files.push({ path: rel, text });
}

(async () => {
  const args = process.argv.slice(2), pos = [], o = { options: {}, company: [], custom: [], keys: [], allow: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const val = () => (i + 1 < args.length ? args[++i] : fail('thiếu giá trị cho ' + a));
    if (a === '-h' || a === '--help') return console.log(HELP);
    else if (a === '-o' || a === '--out') o.out = val();
    else if (a === '--map') o.map = val();
    else if (a === '--check') o.check = true;
    else if (a === '--hide') o.custom.push(...val().split(','));
    else if (a === '--hide-file') o.custom.push(...fs.readFileSync(val(), 'utf8').split(/\r?\n/));
    else if (a === '--ignore') o.allow.push(...val().split(','));
    else if (a === '--company') o.company.push(...val().split(','));
    else if (a === '--max') Object.assign(o.options, R.MAX_LEVEL);
    else if (a === '--profile') {
      const p = JSON.parse(fs.readFileSync(val(), 'utf8').replace(/^\uFEFF/, ''));
      for (const k of ['company', 'custom', 'keys', 'allow']) if (Array.isArray(p[k])) o[k].push(...p[k]);
      o.options = { ...p.options, ...o.options };
    } else if (a === '--key') o.keys.push(...val().split(','));
    else if (['--uuid', '--url', '--strict', '--comments', '--strings'].includes(a)) o.options[a.slice(2)] = true;
    else if (a.startsWith('--no-') && a.slice(5) in R.DEFAULT_OPTIONS) o.options[a.slice(5)] = false;
    else if (a.startsWith('-') && a !== '-') fail('không hiểu tùy chọn ' + a);
    else pos.push(a);
  }
  if (!pos.length) return console.log(HELP);

  if (pos[0] === 'restore') {
    if (!pos[1] || !o.map) fail('cú pháp: restore <file> --map <map.json>');
    return process.stdout.write(R.restore(fs.readFileSync(pos[1], 'utf8'), JSON.parse(fs.readFileSync(o.map, 'utf8'))));
  }

  const files = [], skipped = [], src = pos[0];
  let isDir = false;
  if (src === '-') files.push({ path: '', text: R.decode(fs.readFileSync(0)) || '' });
  else {
    if (!fs.existsSync(src)) fail('không tìm thấy ' + src);
    isDir = fs.statSync(src).isDirectory();
    if (isDir) walk(src, '', files, skipped); else load(src, path.basename(src), files, skipped);
  }
  if (src !== '-' && !o.out && !o.check) fail('cần -o <đích> hoặc --check');
  if (o.out) {
    const a = path.resolve(src), b = path.resolve(o.out);
    if (a === b || (isDir && (b + path.sep).startsWith(a + path.sep))) fail('đích phải nằm ngoài thư mục nguồn');
    if (fs.existsSync(b) && (!isDir || !fs.statSync(b).isDirectory() || fs.readdirSync(b).length)) fail('đích đã tồn tại: ' + b);
    if (o.map && isDir && (path.resolve(o.map) + path.sep).startsWith(b + path.sep)) fail('bảng khôi phục chứa secret thật, không được đặt trong thư mục đích');
  }

  const res = await R.process(files, o);
  if (src === '-' && !o.check) process.stdout.write(res.files[0].text);
  else if (o.out) for (const f of res.files) {
    const dest = isDir ? path.join(o.out, f.path) : o.out;
    fs.mkdirSync(path.dirname(path.resolve(dest)), { recursive: true });
    fs.writeFileSync(dest, f.text);
  }
  if (o.map) fs.writeFileSync(o.map, JSON.stringify(res.map, null, 2), { mode: 0o600 });

  // Báo cáo ra stderr và không bao giờ in giá trị secret
  for (const f of res.findings) console.error(`  ${f.placeholder}  x${f.count}  ${f.files.slice(0, 3).join(', ')}${f.files.length > 3 ? ' ...' : ''}`);
  for (const [f, why] of skipped) console.error(`  bỏ qua ${f} (${why})`);
  const re = await R.process(res.files.map(f => ({ path: f.path, text: f.text })), o);
  if (re.findings.length) console.error(`  CẢNH BÁO: quét lại bản sạch vẫn thấy ${re.findings.length} giá trị nghi ngờ.`);
  const known = R.suggest(res.files);
  if (known.length) console.error('  Có thể là tên nội bộ chưa che: ' + known.slice(0, 15).map(k => k.name).join(', '));
  if (!o.company.some(c => c.trim())) console.error('  Chưa khai báo tên công ty (--company hoặc --profile).');
  console.error(`${files.length} file, ${res.findings.length} giá trị ${o.check ? 'cần che' : 'đã che'}, ${skipped.length} mục bỏ qua.`);
  if (o.check && res.findings.length) process.exitCode = 1;
})().catch(e => fail(e.message));

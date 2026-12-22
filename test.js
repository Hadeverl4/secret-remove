'use strict';
// Chạy: node --test    (mọi secret ở đây đều là giả)
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const R = require('./engine.js');
const run = (text, p = '', s = {}) => R.process([{ path: p, text }], s);

// [tên, path, nội dung, chuỗi không được còn lại]
const LEAK = [
  ['js quoted', 'a.js', `const password = "hunter2";`, 'hunter2'],
  ['ts typed', 'a.ts', `const apiKey: string = 'abc-xyz';`, 'abc-xyz'],
  ['escaped quote', 'a.js', `password = "ab\\"cdTAIL"`, 'cdTAIL'],
  ['camel dbPass', 'a.js', `{ dbPass: 'zzTop' }`, 'zzTop'],
  ['py dict', 'a.py', `os.environ["DB_PASSWORD"] = "s3cr"`, 's3cr'],
  ['py triple', 'a.py', `secret = """line1\nline2"""`, 'line2'],
  ['getenv default', 'a.py', `os.getenv("DB_PASSWORD", "fallback99")`, 'fallback99'],
  ['js fallback', 'a.js', `const t = process.env.JWT_SECRET || "dev-only";`, 'dev-only'],
  ['compare', 'a.js', `if (password === 'letmein') {}`, 'letmein'],
  ['json', 'a.json', `{"client_secret": "abc def"}`, 'abc def'],
  ['json escaped', 'a.json', `"{\\"password\\":\\"innerpw\\"}"`, 'innerpw'],
  ['yaml', 'a.yml', `db:\n  password: p@ss, w;rd # note`, 'w;rd'],
  ['yaml block', 'a.yml', `secret: |\n  aaa\n  bbb\nport: 1`, 'bbb'],
  ['k8s env', 'a.yml', `- name: DB_PASSWORD\n  value: plainpw`, 'plainpw'],
  ['k8s Secret', 'a.yml', `kind: Secret\ndata:\n  foo: aGVsbG8=\n`, 'aGVsbG8='],
  ['properties', 'app.properties', `spring.datasource.password=root&x`, 'root&x'],
  ['env any', '.env', `INTERNAL_THING=something-private`, 'something-private'],
  ['env in code paste', '', `const a = 1;\nDB_PASSWORD=hunter2`, 'hunter2'],
  ['xml', 'a.xml', `<password>tagpw</password>`, 'tagpw'],
  ['xml attr', 'web.config', `<add key="ApiKey" value="attrval"/>`, 'attrval'],
  ['conn string', 'a.cs', `var c = "Server=x;User Id=sa;Password=connpw;";`, 'connpw'],
  ['nháy đơn trong câu', '', "it's here password='abcxyz'", 'abcxyz'],
  ['form body in code', 'a.js', `send("user=a&password=formpw")`, 'formpw'],
  ['url creds', 'a.py', `"postgres://u:p@ss1@db/x"`, 'ss1'],
  ['curl -u', '', `curl -u admin:curlpw https://x.y`, 'curlpw'],
  ['cli flag', '', `tool --token flagtok run`, 'flagtok'],
  ['header', '', `GET / HTTP/1.1\nAuthorization: Bearer abcdef123456\nHost: x`, 'abcdef123456'],
  ['x-api-key', '', `curl -H "X-Api-Key: qwerty1" https://x.y`, 'qwerty1'],
  ['cookie', '', `Cookie: sid=abc; theme=dark9`, 'dark9'],
  ['query', '', `https://x.y/z?access_token=qtok&a=1`, 'qtok'],
  ['aws', 'a.txt', `AKIAIOSFODNN7EXAMPLE`, 'AKIAIOSFODNN7EXAMPLE'],
  ['github', 'a.js', `f("ghp_${'a1B2'.repeat(9)}")`, 'ghp_a1B2'],
  ['anthropic', 'a.js', `f("sk-ant-api03-${'x'.repeat(30)}")`, 'sk-ant'],
  ['jwt', '', `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl`, 'eyJ'],
  ['pem', 'a.py', `K="""-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"""`, 'MIIabc'],
  ['pem cut', '', `-----BEGIN PRIVATE KEY-----\nMIIabcTRUNC`, 'TRUNC'],
  ['aws secret trần', 'a.txt', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'wJalrXUtn'],
  ['header trong code dán', '', 'const a = 1;\nAuthorization: Bearer abcd1234efgh', 'abcd1234'],
  ['mật khẩu toàn ký hiệu', 'a.js', 'password = "!@#$%^&"', '%^&'],
  ['entropy', 'a.js', `init("q8Zt3LmX0vRb7KpW2nYc5HdJ")`, 'q8Zt3LmX'],
  ['email', '', `by duy.t@congty.vn`, 'congty'],
  ['ip', '', `host 10.2.3.4 up`, '10.2.3.4'],
  ['phone', '', `call 0912 345 678`, '345'],
  ['concat', 'a.js', 'const password = "abc1" + "tailpw";', 'tailpw'],
  ['array', 'a.py', 'api_keys = ["firstk1", "secondk2"]', 'secondk2'],
  ['yaml list', 'a.yml', 'passwords:\n  - onepw1\n  - twopw2\nport: 1', 'twopw2'],
  ['tiếng Việt', '', 'Mật khẩu: abcxyz', 'abcxyz'],
  ['câu văn', '', 'server mới, mật khẩu là Abc@123 nhé', 'Abc@123'],
  ['mat_khau', 'a.php', '$mat_khau = "abcxyz";', 'abcxyz'],
  ['họ tên', 'a.json', '{"ho_ten": "Nguyen Van An"}', 'Nguyen'],
  ['địa chỉ', 'a.json', '{"billingAddress": "12 Le Loi, Q1"}', 'Le Loi'],
  ['cccd', '', 'khach 001099012345 da den', '001099012345'],
  ['tài khoản', 'a.json', '{"so_tai_khoan": "19001234567"}', '19001234567'],
  ['client id', 'a.js', 'clientId: "my-app-77"', 'my-app-77'],
  ['db host', 'a.yml', 'db_host: prod-db-01.congty.vn', 'prod-db-01'],
  ['phone quốc tế', '', 'call +1 415 555 2671', '555'],
  ['ipv6', '', 'from 2001:db8:85a3::8a2e:370:7334 ok', '85a3'],
  ['mac', '', 'dev 00:1B:44:11:3A:B7 ok', '3A'],
  ['iban', '', 'pay GB82 WEST 1234 5698 7654 32 now', 'WEST'],
  ['bcrypt', '', 'x $2b$12$' + 'abcdefghij./ABCDEFGHIJ0123456789abcdefghijABCDEFGHIJ0' + ' y', 'ABCDEFGHIJ'],
  ['eth key', 'a.js', 'new Wallet("0x' + '4f3c2a1b'.repeat(8) + '")', '4f3c2a1b'],
  ['sentry', 'a.js', 'init("https://' + '4f3c2a1b'.repeat(4) + '@o1.ingest.sentry.io/2")', '4f3c2a1b'],
  ['mnemonic', 'a.js', 'mnemonic: "apple river stone"', 'river'],
  ['vnpay', 'a.js', 'vnp_HashSecret: "QWERTY", vnp_TmnCode: "DEMOV210"', 'DEMOV210'],
  ['cert', '', '-----BEGIN CERTIFICATE-----\nMIIabc\n-----END CERTIFICATE-----', 'MIIabc'],
  ['arn', '', 'arn:aws:iam::123456789012:role/x', '123456789012'],
  ['win user', '', `C:\\Users\\nguyenvana\\x`, 'nguyenvana'],
];
for (const [name, p, text, secret] of LEAK) test('che: ' + name, async () => {
  const r = await run(text, p);
  assert.ok(!r.files[0].text.includes(secret), r.files[0].text);
  assert.strictEqual(R.restore(r.files[0].text, r.map), text, 'khôi phục phải ra đúng bản gốc');
  assert.strictEqual((await run(r.files[0].text, p)).findings.length, 0, 'quét lại bản sạch phải không còn gì');
});

const KEEP = [
  ['a.js', `const password = getPassword(user);`],
  ['a.js', `const token = req.headers.token;`],
  ['a.js', `const key = process.env.API_KEY;`],
  ['a.ts', `function login(password: string, token?: string) {}`],
  ['a.js', `fetch("/x?token=" + token);`],
  ['a.js', 'fetch(`/x?token=${token}&a=1`);'],
  ['a.py', `max_tokens = 4096\ntokenizer = "cl100k"`],
  ['a.js', `const fields = ["password", "username"];`],
  ['a.js', `const passwordLabel = "Nhap mat khau";`],
  ['a.js', `const compass = "north"; const bypass = "no";`],
  ['a.yml', `password: \${DB_PASSWORD}\nimage: node:20\nhost: 127.0.0.1`],
  ['a.js', 'const time = "12:30:45"; const v = "1.2.3"; const pinned = "yes"; opinion = "ok";'],
  ['a.js', 'const labels = { phone: "Số điện thoại", address: "Địa chỉ" };'],
  ['a.js', 'const jwt = require("jsonwebtoken"); const id = user.clientId;'],
  ['a.yml', 'db_host: localhost\nredis_host: 127.0.0.1'],
  ['a.rs', 'let t = Token::new(x); person.address::<T>(); let p = Pin::new(y);'],
  ['a.py', 'authorization = self.headers.get("x")\nuser_pass = "%s:%s" % (a, b)\nurl = "http://" + proxy'],
  ['a.kt', 'this@MainActivity.webView.goBack()'],
  ['Cargo.lock', 'dependencies = [\n "pin-project",\n "rustix 1.1.4",\n]'],
  ['a.js', 'import x from "@corp/com/components/shared/V2Button3Panel4/view";'],
  ['a.py', "class A(TokenList):\n    token_type = 'phrase'"],
  ['a.md', 'https://github.com/a/b/commit/3860359e3dc75260fb9865f7a8eae00a9ec4733d'],
  ['a.js', 'enc("UTF-8", "SHA-256", "ISO-8859-1", "AES-256"); // see the author of this and copyright notice'],
  ['a.js', 'const p = { a: author || undefined, m: maintainers && x.length };'],
  ['a.js', "const u = await read('Username:', creds.username), p = await ask('Password:', creds.password)"],
  ['a.cpp', 'std::vector<int> a; ns::cafe::run(); int pin = 13;'],
  ['a.css', 'a::before { color: #fff; } b:hover { margin: 0 }'],
  ['.env', `PORT=3000\nNODE_ENV=production`],
  ['a.js', `import { something } from "../components/shared/navigation/index";`],
];
for (const [p, text] of KEEP) test('giữ nguyên: ' + text.slice(0, 45), async () => {
  assert.strictEqual((await run(text, p)).files[0].text, text);
});

test('cùng secret dùng chung placeholder và bị che ở mọi file', async () => {
  const r = await R.process([{ path: 'b.txt', text: 'log: got zebra-77-lamp ok' }, { path: 'c.js', text: 'password="zebra-77-lamp"' }], {});
  assert.match(r.files[0].text, /got REDACTED_PASSWORD_1 ok/);
  assert.match(r.files[1].text, /"REDACTED_PASSWORD_1"/);
});
test('từ riêng: không phân biệt hoa thường, cả tên file', async () => {
  const r = await run('class AcmePay {} // ACME', 'src/acme/x.js', { custom: ['acme'] });
  assert.ok(!/acme/i.test(r.files[0].text + r.files[0].path));
});
test('từ riêng: dấu * và regex', async () => {
  const r = await run('KH001, KHACH, xKH9 HD-123456 HD-12', '', { custom: ['KH0*', '/HD-\\d{6}/'], options: { internal: false } });
  assert.strictEqual(r.files[0].text.replace(/REDACTED_CUSTOM_\d/g, '#'), '#, KHACH, xKH9 # HD-12');
  await assert.rejects(run('x', '', { custom: ['/(/'] }), /không hợp lệ/);
  await assert.rejects(run('x', '', { custom: ['*'] }), /quá rộng/);
});
test('tên biến tự thêm: mọi kiểu viết', async () => {
  const text = 'giaVon = 5000;\nGIA_VON="abc"\n{"gia-von": "xyz"} <gia_von>qqq</gia_von> giaVonLabel2 = other;';
  const out = (await run(text, 'a.js', { keys: ['gia_von'] })).files[0].text;
  for (const v of ['5000', 'abc', 'xyz', 'qqq']) assert.ok(!out.includes(v), out);
  assert.ok(out.includes('giaVonLabel2 = other'), out);
});
test('không bao giờ che', async () => {
  const text = 'password="test_abc" token="demo1"';
  assert.strictEqual((await run(text, 'a.js', { allow: ['test_*', 'demo1'] })).files[0].text, text);
});
test('loại mặc định tắt', async () => {
  const text = 'a 123e4567-e89b-12d3-a456-426614174000 https://shop.vn/x k9x2m4p7q1z8';
  assert.strictEqual((await run(text)).files[0].text, text);
  const out = (await run(text, '', { options: { uuid: true, url: true, strict: true } })).files[0].text;
  assert.ok(!/123e4567|shop|k9x2/.test(out), out);
});
test('bắt cả bản base64 và URL-encode của secret đã biết', async () => {
  const pw = 'S3cr/et+Pass';
  const out = (await run(`password="${pw}"\nx = f("${btoa(pw)}")\ny = g("${encodeURIComponent(pw)}")`, 'a.js')).files[0].text;
  assert.ok(!out.includes(btoa(pw).slice(0, 8)) && !out.includes('S3cr'), out);
});
const CTY = ['Công ty Cổ phần Công nghệ Sao Việt'];
for (const v of ['Sao Việt', 'SAO VIỆT', 'sao viet', 'SaoViet', 'saoviet', 'sao_viet', 'sao-viet', 'SAO_VIET', 'Sao Vie\u0323\u0302t', 'CNSV'])
  test('tên công ty: ' + v, async () => {
    const text = 'x ' + v + ' y', r = await run(text, 'a.js', { company: CTY });
    assert.match(r.files[0].text, /^x REDACTED_COMPANY_1 y$/);
    assert.strictEqual(R.restore(r.files[0].text, r.map), text);
  });
test('tên công ty trong code, domain, đường dẫn, kèm số', async () => {
  const text = 'package com.saoviet.app; class SaoViet2Service {} // https://api.saoviet.vn/v1 saoviet12', p = 'src/com/saoviet/A.java';
  const r = await run(text, p, { company: CTY }), out = r.files[0];
  assert.ok(!/sao.?viet/i.test(out.text + out.path), out.text);
  assert.match(out.text, /package com\.REDACTED_COMPANY_\d+\.app/);
  assert.match(out.text, /https:\/\/REDACTED_HOST_1\/v1/);
  assert.strictEqual(R.restore(out.text, r.map), text);
});
test('tên công ty bị che ở mọi file, không phụ thuộc file trước', async () => {
  const files = [1, 2, 3].map(i => ({ path: `saoviet/${i}.txt`, text: 'https://aaaaaaaaaaaaaaaaaaaa.saoviet.vn\nsaoviet' }));
  for (const f of (await R.process(files, { company: CTY })).files) assert.ok(!/saoviet/.test(f.text + f.path), f.path + f.text);
});
test('tên ngắn không che nhầm giữa từ', async () => {
  const t = async s => (await run(s, 'a.js', { company: ['ACB'] })).files[0].text;
  assert.strictEqual(await t('macbook tacbx Xacbd'), 'macbook tacbx Xacbd');
  for (const v of ['ACBService', 'acb_user', 'getAcb()', 'my-acb']) assert.ok(!/acb/i.test(await t(v)), v);
});
const INSIDE = [
  ['@author Tran Van Binh', 'Binh'], ['Copyright (c) 2024 Mega Foo Ltd. All rights reserved.', 'Mega'], ['// TODO(binhtv): x', 'binhtv'],
  ['Tác giả: Đỗ Văn Bình', 'Bình'], ['(c) 2020-2023, Foo Holdings', 'Foo'], ['fix PAYX-1234 now', 'PAYX-1234'], ['copy \\\\fs01\\ketoan\\a.xls', 'ketoan'], ['D:\\DuAn\\KeToan\\a.sln', 'KeToan'],
  ['git clone git@github.com:foo-corp/core.git', 'foo-corp'], ['https://foo.atlassian.net/browse/X', 'foo.atlassian'],
];
for (const [text, secret] of INSIDE) test('nội bộ: ' + secret, async () => {
  const r = await run(text); assert.ok(!r.files[0].text.includes(secret), r.files[0].text);
  assert.strictEqual(R.restore(r.files[0].text, r.map), text);
});
const COMMENTS = [
  ['a.js', 'const u = "http://x.y/a"; // BIMAT\nconst r = /[/]\\/\\/ok/; /* BIMAT\n BIMAT */ f(\x60//ok $\{a}\x60) // BIMAT', ['"http://x.y/a"', '\\/\\/ok', '//ok $\{a}']],
  ['a.py', '#!/usr/bin/env python\n"""BIMAT"""\nc = "#ok" # BIMAT\ns = """ok2"""\ndef f():\n  """BIMAT"""', ['#!/usr/bin/env python', '"#ok"', 'ok2']],
  ['a.sql', "select '--ok' -- BIMAT", ["'--ok'"]],
  ['a.vue', '<!-- BIMAT --><p>ok3</p><script>\nlet a = 1 // BIMAT\n</script>', ['ok3', 'let a = 1']],
  ['a.yml', 'a: b#ok # BIMAT', ['b#ok']],
  ['a.rs', "fn f<'a>(x: &'a str) { } // BIMAT\nlet c = '\"'; // BIMAT", ["'a>(x: &'a str)"]],
  ['a.js', '// eslint-disable-next-line\nx = a / b; // BIMAT', ['eslint-disable-next-line', 'a / b']],
];
for (const [p, text, keep] of COMMENTS) test('che comment: ' + p + ' ' + text.length, async () => {
  const r = await run(text, p, { options: { comments: true } }), out = r.files[0].text;
  assert.ok(!out.includes('BIMAT'), out); for (const k of keep) assert.ok(out.includes(k), out);
  assert.strictEqual(R.restore(out, r.map), text);
});
test('che mọi chuỗi nhưng giữ import', async () => {
  const text = 'import x from "lib";\nconst y = require("lib2"); f("Doanh thu", \x60a $\{b} c\x60);';
  const r = await run(text, 'a.js', { options: { strings: true } }), out = r.files[0].text;
  assert.ok(out.includes('"lib"') && out.includes('"lib2"') && !out.includes('Doanh') && out.includes('$\{b}'), out);
  assert.strictEqual(R.restore(out, r.map), text);
});
test('gợi ý tên nội bộ và phần cần đọc lại', () => {
  const names = R.suggest([{ path: 'A.java', text: 'package com.megafoo.pay;\nimport org.apache.x;\n// Copyright 2024 Big Bar JSC\nx("https://api.zedcorp.vn/a", "https://github.com/a")' }]).map(s => s.name);
  assert.deepStrictEqual([...names].sort(), ['Big Bar JSC', 'megafoo', 'zedcorp']);
  assert.deepStrictEqual(R.review([{ path: 'a', text: 'https://www.w3.org/x https://la.vn/x\nm = "Chiết khấu đại lý"' }]).map(r => r.kind), ['Domain', 'Chữ tiếng Việt']);
});
test('bỏ che theo lựa chọn', async () => {
  assert.strictEqual((await run('password="demo"', 'a.js', { ignore: ['demo'] })).files[0].text, 'password="demo"');
});
test('không đụng placeholder có sẵn', async () => {
  const r = await run('REDACTED_PASSWORD_1 password="abcd"', 'a.js');
  assert.match(r.files[0].text, /password="REDACTED_PASSWORD_2"/);
});
test('lọc file', () => {
  for (const p of ['x/.git/config', 'node_modules/a.js', 'certs/server.key', 'id_rsa', 'a.png', 'terraform.tfstate']) assert.ok(R.skipReason(p, 1), p);
  assert.strictEqual(R.skipReason('src/a.js', 1), null);
  assert.strictEqual(R.decode(new Uint8Array([1, 0, 2])), null);
  assert.strictEqual(R.decode(new Uint8Array([0xff, 0xfe, 65, 0])), 'A');
});
test('file minify lớn không bị treo', async () => {
  const t = Date.now();
  await run('var a={token:b,password:c,x:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};'.repeat(15000), 'a.min.js');
  await run('a'.repeat(1e6), 'b.txt'); await run('a.'.repeat(5e5), 'c.txt');
  assert.ok(Date.now() - t < 15000, `${Date.now() - t}ms`);
});
test('cli: thư mục, map, check, chặn ghi vào nguồn', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-')), src = path.join(d, 'src'), out = path.join(d, 'out');
  const cli = (...a) => spawnSync(process.execPath, [path.join(__dirname, 'cli.js'), ...a], { encoding: 'utf8' });
  try {
    fs.mkdirSync(path.join(src, '.git'), { recursive: true });
    fs.writeFileSync(path.join(src, '.git', 'config'), 'x');
    fs.writeFileSync(path.join(src, 'a.js'), 'password="hunter2"');
    const r = cli(src, '-o', out, '--map', path.join(d, 'm.json'));
    assert.strictEqual(r.status, 0, r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes('hunter2'));
    assert.deepStrictEqual(fs.readdirSync(out), ['a.js']);
    assert.strictEqual(cli('restore', path.join(out, 'a.js'), '--map', path.join(d, 'm.json')).stdout, 'password="hunter2"');
    fs.writeFileSync(path.join(d, 'p.json'), JSON.stringify({ company: ['Foo Bar'], options: { comments: true } }));
    fs.writeFileSync(path.join(d, 'b.js'), 'x = "foobar" // ghi chu');
    const pr = cli(path.join(d, 'b.js'), '-o', path.join(d, 'b2.js'), '--profile', path.join(d, 'p.json'));
    assert.strictEqual(pr.status, 0, pr.stderr);
    assert.ok(!/foobar|ghi chu/.test(fs.readFileSync(path.join(d, 'b2.js'), 'utf8')));
    assert.strictEqual(cli(src, '--check').status, 1);
    assert.strictEqual(cli(out, '--check').status, 0);
    assert.strictEqual(cli(src, '-o', path.join(src, 'o')).status, 2);
    assert.strictEqual(cli(src, '-o', out).status, 2);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

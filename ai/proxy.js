'use strict';
/* Cửa ra mạng duy nhất của container AI: chỉ CONNECT tới cổng 443 của các host trong allowed-hosts.txt.
   Nhờ vậy AI không gọi được dịch vụ đang chạy trên máy bạn hay trong mạng công ty. */
const http = require('http'), net = require('net'), dns = require('dns').promises, fs = require('fs'), path = require('path');
const rules = fs.readFileSync(process.env.ALLOW_FILE || path.join(__dirname, 'allowed-hosts.txt'), 'utf8').split(/\r?\n/).map(l => l.replace(/#.*/, '').trim().toLowerCase()).filter(Boolean);
const allowed = h => rules.some(r => (r.startsWith('*.') ? h.endsWith(r.slice(1)) : h === r));
const block = new net.BlockList();
for (const [a, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16], ['224.0.0.0', 3]]) block.addSubnet(a, n);
const server = http.createServer((q, r) => { r.writeHead(403); r.end('blocked\n'); });
server.on('connect', async (req, sock, head) => {
  sock.on('error', () => {});
  const m = /^([a-z0-9.-]+):443$/i.exec(req.url), host = m && m[1].toLowerCase();
  const deny = why => { console.log('CHẶN', req.url, why); sock.end('HTTP/1.1 403 Forbidden\r\n\r\n'); };
  if (!host || !allowed(host)) return deny('không có trong allowed-hosts.txt');
  try {
    const { address } = await dns.lookup(host, { family: 4 });
    if (block.check(address)) return deny('trỏ về mạng nội bộ');
    const up = net.connect(443, address, () => { sock.write('HTTP/1.1 200 OK\r\n\r\n'); up.write(head); up.pipe(sock); sock.pipe(up); });
    up.on('error', () => sock.destroy()); sock.on('close', () => up.destroy());
  } catch (e) { deny(e.code || 'lỗi'); }
});
server.listen(+process.env.PORT || 3128, () => console.log('proxy sẵn sàng', server.address().port));

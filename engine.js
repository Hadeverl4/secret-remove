/* Bộ phát hiện & che secret. Không phụ thuộc thư viện, không gọi mạng.
   Dùng chung cho giao diện (index.html) và dòng lệnh (cli.js). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Redactor = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DEFAULT_OPTIONS = {
    entropy: true, email: true, ip: true, phone: true, host: true, user: true, card: true, person: true, ids: true, infra: true, internal: true,
    // Dễ che nhầm nên mặc định tắt
    uuid: false, url: false, strict: false, comments: false, strings: false,
  };
  /** Các loại bật thêm ở mức tối đa. Che mọi chuỗi (strings) để riêng vì làm code khó hiểu hơn nhiều. */
  const MAX_LEVEL = { uuid: true, url: true, strict: true, comments: true };
  const MAX_FILE_SIZE = 5 * 1024 * 1024;

  // ---------------------------------------------------------------- Lọc file
  const SKIP_DIRS = new Set(['.git', '.svn', '.hg', 'node_modules', 'bower_components', '__pycache__', '.venv', 'venv',
    'dist', 'build', 'out', 'target', 'bin', 'obj', '.next', '.nuxt', '.gradle', '.idea', '.vs', '.cache',
    'coverage', '.terraform', '.aws', '.ssh', '.gnupg', '.kube']);
  const KEY_FILE = /(^id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|p12|pfx|jks|keystore|kdbx?|ppk|asc|gpg|p8|der|crt|cer|ovpn|tfstate|tfstate\.backup))$/i;
  const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|psd|mp[34]|wav|ogg|flac|mov|avi|mkv|webm|zip|rar|7z|t?gz|bz2|xz|tar|jar|war|class|exe|dll|so|dylib|o|a|lib|pdb|pyc|wasm|pdf|docx?|xlsx?|pptx?|woff2?|ttf|otf|eot|db|sqlite3?|mdb|bin|dat|iso|apk|aab|ipa)$/i;

  const baseName = p => p.split(/[\\/]/).pop();

  /** Lý do bỏ qua file/thư mục, hoặc null nếu cần xử lý. */
  function skipReason(path, size) {
    const parts = path.split(/[\\/]/);
    const dir = parts.slice(0, -1).find(p => SKIP_DIRS.has(p.toLowerCase()));
    if (dir) return 'thư mục ' + dir;
    const name = parts[parts.length - 1];
    if (KEY_FILE.test(name)) return 'file khóa / chứng chỉ / state';
    if (BINARY_EXT.test(name)) return 'file nhị phân';
    if (size > MAX_FILE_SIZE) return 'lớn hơn 5 MB';
    return null;
  }

  /** Uint8Array -> chuỗi, hoặc null nếu là dữ liệu nhị phân. */
  function decode(bytes) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes);
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes);
    if (bytes.includes(0)) return null;
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch (e) { return new TextDecoder('windows-1252').decode(bytes); }
  }

  // ---------------------------------------------------------------- Mẫu theo nhà cung cấp
  // [loại, regex]. Nếu có nhóm (?<v>...) thì chỉ che nhóm đó.
  const PROVIDERS = [
    ['PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|[A-Za-z0-9+/=\s\\]*)/g],
    ['PRIVATE_KEY', /PuTTY-User-Key-File-\d[\s\S]*?Private-MAC: [0-9a-f]+/g],
    ['AWS_KEY', /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g],
    ['ANTHROPIC_KEY', /\bsk-ant-[\w-]{16,}/g],
    ['OPENAI_KEY', /\bsk-(?!ant-)[\w-]{20,}/g],
    ['GITHUB_TOKEN', /\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,})/g],
    ['GITLAB_TOKEN', /\bgl(?:pat|ptt|dt|rt|cbt|soat)-[\w.-]{16,}/g],
    ['GOOGLE_KEY', /\bAIza[\w-]{30,}/g],
    ['GOOGLE_OAUTH', /\b(?:GOCSPX-[\w-]{20,}|ya29\.[\w-]{20,}|1\/\/0[\w-]{30,})/g],
    ['SLACK_TOKEN', /\bx(?:ox[abeoprs]|app)-[\w-]{10,}/g],
    ['WEBHOOK_URL', /https:\/\/(?:hooks\.slack\.com\/(?:services|workflows)|(?:\w+\.)?discord(?:app)?\.com\/api\/webhooks|[\w.-]+\.webhook\.office\.com)\/[^\s"'`<>)]+/g],
    ['STRIPE_KEY', /\b(?:[sr]k_(?:live|test)_\w{10,}|whsec_[\w+/=]{16,})/g],
    ['SENDGRID_KEY', /\bSG\.[\w-]{16,}\.[\w-]{16,}/g],
    ['TWILIO_ID', /\b(?:AC|SK)[0-9a-f]{32}\b/g],
    ['MAILGUN_KEY', /\bkey-[0-9a-f]{32}\b/g],
    ['NPM_TOKEN', /\bnpm_[A-Za-z0-9]{30,}/g],
    ['PYPI_TOKEN', /\bpypi-[\w-]{50,}/g],
    ['TELEGRAM_TOKEN', /(?<!\d)\d{8,10}:AA[\w-]{32,}/g],
    ['DISCORD_TOKEN', /\b[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,}/g],
    ['API_TOKEN', /\b(?:hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{30,}|xai-[A-Za-z0-9]{30,}|dop_v1_[0-9a-f]{40,}|dapi[0-9a-f]{32}|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}|hv[sb]\.[\w-]{20,}|ntn_\w{30,}|lin_api_\w{30,}|sbp_[0-9a-f]{30,}|sb_secret_[\w-]{20,}|sq0[a-z]{3}-[\w-]{20,}|EAA[A-Za-z0-9]{60,}|PMAK-[\w-]{40,}|figd_[\w-]{30,}|dckr_pat_[\w-]{20,})/g],
    ['API_TOKEN', /\b(?:ATATT3[\w=-]{20,}|ATCTT3[\w=-]{20,}|ATBB[A-Za-z0-9]{28,}|dp\.(?:pt|st|ct|sa)\.[\w.-]{30,}|gl(?:sa|c)_[\w+/=]{28,}|NRAK-[A-Z0-9]{27}|LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{28,}|pplx-[A-Za-z0-9]{32,}|r8_[A-Za-z0-9]{30,}|fw_[A-Za-z0-9]{20,}|pcsk_\w{30,}|lsv2_[a-z]{2}_\w{30,}|tvly-[\w-]{20,}|rnd_[A-Za-z0-9]{24,}|nfp_[A-Za-z0-9]{30,}|pscale_\w+_[\w.-]{30,}|re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}|xkeysib-[\w-]{40,}|[0-9a-f]{32}-us\d{1,2}|AGE-SECRET-KEY-1[A-Z0-9]{50,}|HRKU-[\w-]{30,}|CFPAT-[\w-]{40,}|rubygems_[0-9a-f]{40,}|oy2[a-z0-9]{43}|dckr_oat_[\w-]{20,}|vc[pkiar]_[A-Za-z0-9]{24,}|pat[A-Za-z0-9]{14}\.[0-9a-f]{64}|[A-Za-z0-9]{14}\.atlasv1\.[\w=-]{60,}|6L[\w-]{38}|[ps]k\.eyJ[\w.-]{20,})/g],
    ['AZURE_KEY', /(?<![\w~.-])[\w~.-]{3}\dQ~[\w~.-]{31,34}/g],
    ['SENTRY_DSN', /\bhttps?:\/\/[0-9a-f]{32}@[^\s"'`<>]+/g],
    ['CERTIFICATE', /-----BEGIN (?:TRUSTED )?CERTIFICATE-----(?:[\s\S]*?-----END (?:TRUSTED )?CERTIFICATE-----|[A-Za-z0-9+/=\s\\]*)/g],
    ['CRYPTO_KEY', /\b(?:0x[0-9a-fA-F]{64}|[xyz]prv[1-9A-HJ-NP-Za-km-z]{100,}|[5KL][1-9A-HJ-NP-Za-km-z]{50,51})\b/g],
    ['PASSWORD_HASH', /\$(?:2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}|[156]\$[^\s:$"'`]{1,64}\$[./A-Za-z0-9]{20,}|argon2(?:id|i|d)\$[^\s"'`]{20,}|(?:pbkdf2|scrypt)[\w-]*\$[^\s"'`]{20,})/g],
    ['PASSWORD', /(?:password|passcode|passwd|pass|token|pin|mật[ \t]?khẩu|mat[ \t]?khau|\bmk)[ \t]+(?:is|là|la)[ \t]*:?[ \t]+["'`]?(?<v>(?=[^\s"'`]*[\d!@#$%^&*])[^\s"'`]{4,})/gi],
    ['AWS_ACCOUNT', /\barn:aws[\w-]*:[\w-]*:[\w-]*:(?<v>\d{12})(?=:)/g],
    ['JWT', /\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*){0,3}/g],
    ['AZURE_KEY', /\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=(?<v>[^;\s"'`]+)/gi],
    ['SIGNATURE', /[?&](?:sig|signature|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|code)=(?<v>[^&\s"'`<>]{8,})/gi],
    ['URL_PASSWORD', /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@"'`<>]*:(?<v>[^\s"'`<>]+)@(?=[\w[\-.$%{])/gi],
    // Header HTTP, cả dạng `Header: value` lẫn "Header": "value"
    ['AUTHORIZATION', /\b(?:Proxy-)?Authorization\\?["']?\s*[:=,]\s*\\?["'`]?(?:(?:Bearer|Basic|Token|Digest|ApiKey|AWS4-HMAC-SHA256)\s+)?(?<v>[^\s"'`\\][^\r\n"'`\\]*)/gi],
    ['AUTHORIZATION', /\b(?:Bearer|Basic)\s+(?<v>(?=[\w.~+/-]*[\d+/=._-])[\w.~+/-]{8,}=*)/g],
    ['COOKIE', /\b(?:Set-)?Cookie\\?["']?\s*[:,]\s*\\?["'`]?(?<v>[^\s"'`\\=;]+=[^\r\n"'`\\]*)/gi],
    ['PASSWORD', /\bcurl\b[^\r\n]*?\s(?:-u|--user)[\s=]*["']?[^\s:"']+:(?<v>[^\s"']+)/g],
    ['PASSWORD', /\b(?:mysql|mysqldump|mariadb)\b[^\r\n]*?\s-p(?<v>[^\s"']+)/g],
    ['PASSWORD', /\bsshpass\s+-p\s*["']?(?<v>[^\s"']+)/g],
    ['PASSWORD', /\bmachine\s+\S+\s+login\s+\S+\s+password\s+(?<v>\S+)/g],
    ['NPM_TOKEN', /_auth(?:Token)?\s*=\s*["']?(?<v>[^\s"']+)/g],
  ];

  // ---------------------------------------------------------------- Gán theo tên biến
  // Mỗi nhóm: regex tên biến, từ ngắn cần đứng riêng (short), tùy chọn bật/tắt (opt), loại placeholder
  const GROUPS = [
    { re: /pass(?:word|wd|phrase|code|key)?|pwd|m[aậ]t[ _-]?kh[aẩ]u|secret|bi[_-]?mat|token|api[_-]?key|app[_-]?key|access[_-]?(?:key|code)|private[_-]?key|secret[_-]?key|(?:auth|account|license|master|service|encrypt(?:ion)?|decrypt(?:ion)?|sign(?:ing|ature)?|checksum|hash|hmac|cookie|storage|shared|subscription|activation|product|root|admin|webhook|jwt|aes|des|rsa|cipher|session)[_-]?key|credentials?|connection[_-]?string|conn[_-]?str|chuoi[_-]?ket[_-]?noi|session[_-]?id|webhook|mnemonic|seed[_-]?phrase|recovery[_-]?(?:phrase|codes?)|backup[_-]?codes?|activation[_-]?code|verification[_-]?code|serial[_-]?number|ma[_-]?(?:pin|otp|xac[_-]?(?:thuc|minh))|x[_-]?auth|salt|otp|cvv|cvc|pin|psk|dsn|jwt|hmac|csrf|xsrf/gi,
      short: /^(pass|pwd|salt|otp|cvv|cvc|pin|psk|dsn|jwt|hmac|token|secret)$/i },
    { opt: 'person', type: 'PERSON_INFO', re: /ho[_-]?(?:va[_-]?)?ten|(?:full|first|last|middle|sur|customer|client|user|contact|owner|patient|student|employee|receiver|recipient|sender|holder|beneficiary)[_-]?name|ten[_-]?(?:khach(?:[_-]?hang)?|nguoi[_-]?\w{1,10}|nhan[_-]?vien|chu[_-]?\w{1,10}|dang[_-]?nhap)|dia[_-]?chi|(?:street|home|billing|shipping|mailing|postal|delivery)?[_-]?address|ngay[_-]?sinh|birth[_-]?(?:day|date)|date[_-]?of[_-]?birth|dob|cccd|cmnd|can[_-]?cuoc|national[_-]?id|identity[_-]?(?:number|card|no)|citizen[_-]?id|passport(?:[_-]?(?:no|number))?|ssn|social[_-]?security(?:[_-]?number)?|driver[_-]?licen[sc]e|(?:so[_-]?)?dien[_-]?thoai|sdt|(?:phone|mobile|tel)(?:[_-]?(?:number|no))?|telephone|(?:so[_-]?)?tai[_-]?khoan|stk|(?:bank[_-]?)?account[_-]?(?:number|no)|bank[_-]?account|card[_-]?(?:number|no)|so[_-]?the|iban|swift(?:[_-]?code)?|ma[_-]?so[_-]?thue|mst|tax[_-]?(?:id|code|number)|luong|salary|bien[_-]?so(?:[_-]?xe)?|license[_-]?plate|bhyt|bhxh|medical[_-]?record/gi },
    { opt: 'ids', type: 'ID', re: /(?:client|tenant|app|application|subscription|account|merchant|partner|project|organization|org|workspace|customer|khach[_-]?hang|device|chat|channel|guild)[_-]?id|account[_-]?sid|ma[_-]?(?:khach(?:[_-]?hang)?|kh|nv|nhan[_-]?vien|hop[_-]?dong|don[_-]?hang)|(?:tmn|partner|merchant|customer|employee)[_-]?code|contract[_-]?(?:no|number|id)/gi },
    { opt: 'infra', type: 'INFRA', re: /(?:db|database|redis|mysql|mariadb|postgres(?:ql)?|pg|mongo(?:db)?|mssql|oracle|smtp|imap|mail|ftp|sftp|ssh|vpn|proxy|rabbitmq|amqp|mqtt|kafka|elastic(?:search)?|ldap|minio|s3|datasource)[_.-]?(?:host(?:name)?|server|user(?:name)?|name|ur[li]|database|db|bucket|endpoint)|initial[_-]?catalog|data[_-]?source|user[_-]?id|bucket(?:[_-]?name)?|private[_-]?ip|internal[_-]?(?:url|host|domain)/gi },
  ];
  const HARMLESS_SUFFIX = /(label|placeholder|hint|fields?|name|type|ur[li]|endpoint|length|len|count|limit|size|expir\w*|expires?_?in|ttl|regex|pattern|policy|required|enabled|valid\w*|errors?|message|title|path|file|header|prefix|min|max|version|izer\w*|iz\w*)$/i;
  const STRONG = /[\d!@#$%^&*+=]/;

  function typeForWord(w) {
    w = w.toLowerCase();
    if (/^(pass|pwd|mat)/.test(w)) return 'PASSWORD';
    if (/token|session/.test(w)) return 'TOKEN';
    if (/key/.test(w)) return 'API_KEY';
    if (/conn/.test(w)) return 'CONNECTION_STRING';
    return 'SECRET';
  }

  /** Giá trị chỉ là tham chiếu/chỗ trống, không phải secret thật. */
  function isReference(v) {
    v = v.trim();
    if (!v || /^REDACTED_[A-Z0-9_]+$/.test(v)) return true;
    // Chuỗi định dạng ("%s:%s", "{0}:{1}", "${a}@${b}") hoặc chỉ có dấu câu
    const rest = v.replace(/%\w|\{[\w.]*\}|\$\{[\w.]*\}/g, '');
    if (!/[\p{L}\d]/u.test(rest) && (rest !== v || v.length <= 3)) return true;
    if (/^(?:[a-z][\w+.-]*:\/\/|Bearer|Basic|Digest)$/i.test(v)) return true;
    return /^(null|nil|none|undefined|true|false|string|str|number|int|bool|boolean|any|object|bytes|text|optional|required|password|token|secret|key|\|[-+]?|>[-+]?|[*x.•-]+)$/i.test(v)
      || /^\$\{\{?[\w.\s-]+\}?\}$/.test(v) || /^\$[A-Z_][A-Z0-9_]*$/.test(v) || /^\$\([^)]*\)$/.test(v)
      || /^\{\{[^}]*\}\}$/.test(v) || /^\{\w*\}$/.test(v) || /^<[^<>]*>$/.test(v) || /^%\w+%$/.test(v)
      || /^(process\.env|import\.meta\.env|os\.environ|os\.getenv|System\.getenv|ENV\[)/.test(v)
      || /^your[-_ ][a-z-_ ]*$/i.test(v);
  }

  const CODE_EXT = /\.([cm]?[jt]sx?|vue|svelte|py|java|kt|kts|scala|groovy|cs|vb|fs|go|rs|rb|php|swift|m|mm|c|cc|cpp|h|hpp|dart|lua|pl|r|sql|ipynb|html?|css|s[ac]ss|less)$/i;
  function kindOf(path, text) {
    const name = baseName(path || '');
    if (/^\.env|\.env$/i.test(name)) return 'env';
    if (CODE_EXT.test(name)) return 'code';
    if (!path && /^\s*(import |from \w+ import|def |const |let |var |function |class |public |private |using |package |#include|func |async )/m.test(text)) return 'code';
    return 'config';
  }

  /** Từ khóa có đứng riêng trong tên biến không: db_pass, dbPass, PASS nhưng không phải compass. */
  function wordOk(text, m, g) {
    if (g.short && !g.short.test(m[0])) return true;
    const w = m[0], prev = text[m.index - 1] || '', next = text[m.index + w.length] || '';
    const long = /^(token|secret)$/i.test(w);
    const left = long || !/[A-Za-z]/.test(prev) || (/[A-Z]/.test(w[0]) && /[a-z]/.test(prev));
    const right = !/[a-z]/i.test(next) || (/[a-z]/.test(w[w.length - 1]) && /[A-Z]/.test(next)) || (/s/i.test(next) && !/[a-z]/i.test(text[m.index + w.length + 1] || ''));
    return left && right;
  }

  const LOCAL_VALUE = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|::1?|example\.(com|org|net)|\d)$/i;
  const LABEL_VALUE = /^(nhập|nhap |vui lòng|chọn|enter |please|select |your |e\.g|vd|ví dụ|họ|tên|địa chỉ|số |ngày|mã |email|phone|address|name\b|full name|first name|last name|birth|không |invalid)/i;
  /** Giá trị không đáng che trong nhóm này. */
  function harmless(v, g) {
    if (isReference(v)) return true;
    if (g.force || !g.opt) return false;
    v = v.trim();
    return LOCAL_VALUE.test(v) || (g.opt === 'person' && LABEL_VALUE.test(v));
  }

  /** "ma_khach_hang" khớp cả maKhachHang, MA-KHACH-HANG. */
  function keyGroup(names) {
    const alts = names.map(n => n.trim().replace(/[:=]+$/, '')).filter(Boolean)
      .map(n => n.replace(/([a-z\d])([A-Z])/g, '$1_$2').split(/[_\s.-]+/).filter(Boolean).map(p => p.split('*').map(escapeRe).join('\\w*')).join('[_.\\s-]?'))
      .filter(p => p && p !== '\\w*').sort((a, b) => b.length - a.length);
    return alts.length ? { force: true, type: 'CUSTOM', re: new RegExp(alts.join('|'), 'gi') } : null;
  }

  /** Một dòng luật: từ thường, mẫu có dấu *, hoặc /regex/. full = phải khớp toàn bộ giá trị. */
  function compileRule(rule, full) {
    const r = rule.trim();
    if (!r) return null;
    const rx = r.match(/^\/(.+)\/([imsu]*)$/);
    if (rx) {
      try { return new RegExp(full ? `^(?:${rx[1]})$` : rx[1], [...new Set(rx[2] + 'g')].join('')); }
      catch (e) { throw new Error('Luật không hợp lệ: ' + r); }
    }
    if (!r.replace(/\*/g, '').trim()) throw new Error('Luật quá rộng: ' + r);
    let src = r.split(/\*+/).map(escapeRe).join('[^\\s"\'`<>,;(){}[\\]]*');
    if (full) src = `^${src}$`;
    else if (r.includes('*') && /^\w/.test(r)) src = '(?<!\\w)' + src;
    return new RegExp(src, 'gi');
  }

  /** Dấu nháy đang mở ở cuối đoạn s, hoặc ''. */
  function openQuote(s) {
    let q = '';
    for (let i = 0; i < s.length; i++) {
      if (s[i] === '\\') i++;
      else if (q ? s[i] === q : /["'`]/.test(s[i])) q = q ? '' : s[i];
    }
    return q;
  }

  const SEP = /(?:\\?["'`])?\s?[\])]?\s*(?:\??:[ \t]*[\w<>[\]|?. ]{1,40}=(?![=>])|[!=]==?|:=|=>|\|\||\?\?|\?:|or(?=\s)|:(?!:)|[=(,])\s*/y;
  const QUOTED = [
    /[a-zA-Z@$]{0,2}("""|''')(?<v>[\s\S]*?)\1/y,
    /(\\+["'])(?<v>(?:(?!\\+["'])[^\r\n])*)\\+["']/y,
    /[a-zA-Z@$]{0,2}"(?<v>(?:\\.|[^"\\\r\n])*)"/y,
    /[a-zA-Z@$]{0,2}'(?<v>(?:\\.|[^'\\\r\n])*)'/y,
    /`(?<v>(?:\\.|[^`\\])*)`/y,
    /["'](?<v>[^\r\n]{1,2000})/y, // thiếu dấu đóng
  ];
  const at = (re, text, i) => { re.lastIndex = i; return re.exec(text); };

  function scanAssignments(text, kind, add, g) {
    const WORD = g.re;
    WORD.lastIndex = 0;
    let m;
    while ((m = WORD.exec(text))) {
      if (!wordOk(text, m, g)) continue;
      let end = m.index + m[0].length;
      const suffix = at(/[\w.-]{0,60}/y, text, end)[0];
      if (!g.force && HARMLESS_SUFFIX.test(suffix)) continue;
      end += suffix.length;
      const type = g.type || typeForWord(m[0]);
      // Chỉ nhìn tối đa 200 ký tự phía trước để dòng minify rất dài không làm chậm;
      // \u0001 đánh dấu "chưa tới đầu dòng" nên các mẫu bắt đầu bằng ^ không khớp nhầm
      const win = text.slice(Math.max(0, m.index - 200), m.index), nl = win.lastIndexOf('\n');
      const before = nl >= 0 ? win.slice(nl + 1) : (m.index > 200 ? '\u0001' : '') + win;
      const open = openQuote(before);

      // --password abc
      const flag = /(?:^|\s)--?[\w-]*$/.test(before) && at(/(?:\s+|=)["']?([^\s"']+)/y, text, end);
      if (flag && !flag[1].startsWith('-') && !harmless(flag[1], g)) {
        const s = end + flag[0].length - flag[1].length;
        add(s, s + flag[1].length, type); continue;
      }

      const sep = at(SEP, text, end);
      if (!sep) continue;
      const pos = end + sep[0].length;
      const loose = /[(,]\s*$/.test(sep[0]); // f("KEY", "value"): chỉ nhận giá trị trông như secret

      // "?token=" + bien, ask('Password:', x): dấu nháy ở đây là dấu ĐÓNG chuỗi, không phải giá trị
      if (open && text[pos] === open && /^\s*[:=]\s*$/.test(sep[0]) && /^\s*(?:[,)+;.\]}]|$)/.test(text.slice(pos + 1, pos + 12).split('\n')[0])) continue;

      let q = null;
      for (const re of QUOTED) if ((q = at(re, text, pos))) break;
      if (q) {
        const v = q.groups.v;
        if (loose && !g.force && (g.opt || !(v.length >= 6 && STRONG.test(v)))) continue;
        const s = pos + q[0].indexOf(v, q[0].search(/["'`]/));
        if (!harmless(v, g)) add(s, s + v.length, type);
        // "abc" + "def"
        let next = pos + q[0].length, more;
        while (!loose && (more = at(/\s*(?:\+|\.\.?|&)\s*(["'])((?:\\.|(?!\1)[^\\\r\n])*)\1/y, text, next))) {
          next += more[0].length;
          if (!harmless(more[2], g)) add(next - 1 - more[2].length, next - 1, type);
        }
        continue;
      }
      if (loose || !/[:=]\s*$/.test(sep[0])) continue;

      // passwords = ["a", "b"]
      const arr = at(/\[[^\][]{0,5000}\]/y, text, pos);
      if (arr) {
        for (const x of arr[0].matchAll(/(["'`])((?:\\.|(?!\1)[^\\])*)\1/g))
          if ((x[2].length >= 4 || g.force) && !harmless(x[2], g)) add(pos + x.index + 1, pos + x.index + 1 + x[2].length, type);
        continue;
      }
      const envStyle = /^\s*(?:export\s+|set\s+)?[A-Z0-9_]*$/.test(before) && /^[A-Z0-9_]+$/.test(m[0] + suffix) && /^=\S?/.test(sep[0]) && !/\s/.test(sep[0]);
      const inString = open && sep[0] === '='; // "Server=x;Password=abc;"
      if (inString && /^(?:\$?\{|%[sdv@]|\$[a-zA-Z_])/.test(text.slice(pos, pos + 3))) continue;
      const config = kind !== 'code' || envStyle || inString;
      // Khối YAML nhiều dòng: password: |
      const block = config && at(/[|>][-+]?[ \t]*\r?\n((?:[ \t]+[^\r\n]*(?:\r?\n|$))+)/y, text, pos);
      if (block) {
        const s = pos + block[0].length - block[1].length;
        const body = block[1].replace(/\s+$/, ''), lead = body.match(/^\s*/)[0].length;
        add(s + lead, s + body.length, type); continue;
      }
      // passwords:\n  - a\n  - b
      const list = config && /:\s*\n/.test(sep[0]) && at(/(?:-[ \t]+[^\r\n]*(?:\r?\n[ \t]*|$))+/y, text, pos);
      if (list) {
        for (const x of list[0].matchAll(/-[ \t]+["']?([^\r\n"']+)/g))
          if (!/^[\w.-]+:(\s|$)/.test(x[1]) && !harmless(x[1], g)) add(pos + x.index + x[0].length - x[1].length, pos + x.index + x[0].trimEnd().length, type);
        continue;
      }
      if (/[\r\n]/.test(sep[0])) continue; // giá trị nằm ở dòng khác: là mapping con
      const wholeLine = config && /^\s*(?:export\s+|set\s+|-\s+)?["']?[\w.-]*$/.test(before);
      const u = at(wholeLine ? /[^\r\n]+/y : /[^\s"'`,;&<>)}\]]+/y, text, pos);
      if (!u) continue;
      let v = u[0];
      if (wholeLine) v = v.replace(/\s+#.*$/, '').replace(/[\s,;]+$/, '');
      if (harmless(v, g) || /^[\[{]/.test(v)) continue;
      if (/^[A-Za-z_$][\w$.:]*(?:->\w+)*\(/.test(v)) continue; // lời gọi hàm
      if (!config && /^\(/.test(v)) continue;
      if (!config && !(g.force && /^-?\d/.test(v)) && /^[&*!]?[A-Za-z_$][\w$.]*(?:->\w*|\[|\?|!)*|^-?\d+$/.test(v)) continue; // biến trong code
      if (/^token/i.test(m[0]) && /^\d{1,7}$/.test(v)) continue; // max_tokens = 4096
      add(pos, pos + v.length, type);
    }
  }

  function scanStructured(text, kind, add, groups) {
    const each = (re, fn) => { for (const m of text.matchAll(re)) fn(m); };
    const sensitive = k => {
      for (const g of groups) {
        g.re.lastIndex = 0; let m;
        while ((m = g.re.exec(k))) if (wordOk(k, m, g) && (g.force || !HARMLESS_SUFFIX.test(k.slice(m.index + m[0].length)))) return { type: g.type || typeForWord(m[0]), g };
      }
      return null;
    };
    const tail = (m, v, hit) => { if (hit && !harmless(v, hit.g)) { const s = m.index + m[0].lastIndexOf(v); add(s, s + v.length, hit.type); } };

    // <password>abc</password>
    each(/<([\w:.-]+)(?:\s[^<>]*)?>([^<>]+)(?=<\/\1)/g, m => tail(m, m[2].trim(), sensitive(m[1])));
    // key="ApiKey" value="abc"  |  {"name":"DB_PASSWORD","value":"abc"}  |  - name: DB_PASSWORD\n  value: abc
    each(/\b(?:key|name|id)\\?["']?\s*[:=]\s*\\?["']?([\w.:-]+)\\?["']?[\s,]*\\?["']?(?:value|content)\\?["']?\s*[:=]\s*(?:\\?["'])?([^\r\n"'<>\\]+)/gi,
      m => tail(m, m[2].trim(), sensitive(m[1])));

    if (kind === 'env') {
      each(/^[ \t]*(?:export[ \t]+)?[\w.-]+[ \t]*=[ \t]*(?:"((?:\\.|[^"\\])*)"|'([^']*)'|([^\r\n]*))/gm, m => {
        const v = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3].replace(/\s+#.*$/, '').trim();
        if (/^(\d{1,5}|development|production|staging|test|testing|local|localhost|debug|info|warn|warning|error|on|off|yes|no|utf-?8)$/i.test(v)) return;
        tail(m, v, { type: 'ENV_VALUE', g: {} });
      });
    }
    // Kubernetes Secret: mọi giá trị trong data/stringData
    if (/^\s*kind:\s*["']?Secret\b/m.test(text)) {
      each(/^([ \t]*)(?:data|stringData):[ \t]*\r?\n((?:\1[ \t]+[^\r\n]*(?:\r?\n|$)|[ \t]*\r?\n)+)/gm, b => {
        const base = b.index + b[0].length - b[2].length;
        for (const m of b[2].matchAll(/^[ \t]+[\w.-]+:[ \t]*["']?([^\r\n"']+)/gm))
          if (!isReference(m[1])) { const s = base + m.index + m[0].length - m[1].length; add(s, s + m[1].trimEnd().length, 'SECRET'); }
      });
    }
  }

  // ---------------------------------------------------------------- Chuỗi ngẫu nhiên & thông tin cá nhân
  function entropy(s) {
    const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1;
    return Object.values(c).reduce((e, n) => e - n / s.length * Math.log2(n / s.length), 0);
  }
  function looksRandom(s, strict) {
    if (/^[0-9a-f]+$/i.test(s)) return s.length >= 32 && /\d/.test(s) && /[a-f]/i.test(s) && entropy(s) > 3;
    if (strict) return /\d/.test(s) && /[A-Za-z]/.test(s) && entropy(s) >= 3;
    const digits = (s.match(/\d/g) || []).length, e = entropy(s);
    return /[a-z]/.test(s) && /[A-Z]/.test(s) && (digits >= 3 && e >= 3.8 || digits >= 1 && s.length >= 32 && e >= 4.3);
  }
  function luhn(d) {
    let sum = 0;
    for (let i = 0; i < d.length; i++) { let n = +d[d.length - 1 - i]; if (i % 2 && (n *= 2) > 9) n -= 9; sum += n; }
    return sum % 10 === 0;
  }

  const LOCK_FILE = /(^|[\\/])(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|poetry\.lock|Cargo\.lock|Gemfile\.lock|go\.sum|uv\.lock|npm-shrinkwrap\.json)$/i;
  function scanGeneral(text, path, opt, add) {
    const each = (re, fn) => { for (const m of text.matchAll(re)) fn(m); };
    const lock = LOCK_FILE.test(path || '');
    const minLen = opt.strict ? 12 : 24;
    if ((opt.entropy || opt.strict) && !lock) each(opt.strict ? /[A-Za-z0-9+/_=-]{12,}/g : /[A-Za-z0-9+/_=-]{24,}/g, m => {
      if (/(?:base64,|sha(?:256|384|512)-)$/.test(text.slice(Math.max(0, m.index - 7), m.index)) || /^sha(256|384|512)-/.test(m[0]) || /REDACTED_/.test(m[0])) return;
      // KEY=giá-trị dính liền: chỉ xét phần sau dấu =
      const eq = m[0].search(/=(?=[^=])/);
      const v = eq >= 0 ? m[0].slice(eq + 1) : m[0];
      const start = m.index + m[0].length - v.length;
      if (/^(R0lGOD|iVBORw0KGgo|\/9j\/4|UklGR|PHN2Zy)/.test(v) || /abcdefghijklmnop/i.test(v)) return; // ảnh nhúng, bảng chữ cái
      // Đường dẫn (nhiều đoạn là chữ thường): xét từng đoạn riêng
      const parts = v.split('/');
      if (parts.length >= 3 && parts.filter(p => /^[A-Za-z]?[a-z-]{2,}$/.test(p)).length >= 2) {
        let p = start;
        for (const part of parts) { if (part.length >= minLen && !/^[0-9a-f]{40}$/.test(part) && looksRandom(part, opt.strict)) add(p, p + part.length, 'RANDOM_STRING'); p += part.length + 1; }
      } else if (v.length >= minLen && looksRandom(v, opt.strict)) add(start, start + v.length, 'RANDOM_STRING');
    });
    if (opt.email) each(/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g, m => {
      if (!/^(?:this|super|self)@/.test(m[0]) && !/@(?:[\w-]+\.)?example\.(com|org|net)$|^git@/i.test(m[0])) add(m.index, m.index + m[0].length, 'EMAIL');
    });
    if (opt.ip) each(/(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.]*\d)/g, m => {
      const o = m.slice(1, 5).map(Number);
      if (o.some(n => n > 255) || o[0] === 127 || o[0] === 0 || o[0] === 255) return;
      add(m.index, m.index + m[0].length, 'IP');
    });
    if (opt.ip) {
      // IPv6 (ít nhất 4 nhóm, hoặc có :: và một nhóm dài) và địa chỉ MAC
      each(/(?<![\w:.])(?:[0-9a-f]{1,4}:){3,7}(?::?[0-9a-f]{1,4}){1,4}(?![\w:])|(?<![\w:.])[0-9a-f]{3,4}(?::[0-9a-f]{1,4}){0,5}::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?(?![\w:])/gi, m => {
        if (/^\d{1,2}(:\d{1,2})+$/.test(m[0]) && !/^(\d\d:){5}\d\d$/.test(m[0])) return; // giờ:phút:giây
        add(m.index, m.index + m[0].length, 'IP');
      });
      each(/(?<![\w:-])[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}(?![\w:-])/gi, m => add(m.index, m.index + m[0].length, 'MAC'));
    }
    if (opt.uuid) each(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, m => add(m.index, m.index + m[0].length, 'UUID'));
    if (opt.url) each(/\b(?:https?|wss?|ftps?|sftp|ssh):\/\/[^\s"'`<>)\]}]+/gi, m => {
      if (!/^\w+:\/\/(localhost|127\.0\.0\.1|(www\.)?(w3\.org|schemas?\.\w+|example\.(com|org|net)))\b/i.test(m[0])) add(m.index, m.index + m[0].length, 'URL');
    });
    if (opt.person) {
      each(/(?<![\w.+-])0(?:0[1-9]|[1-8]\d|9[0-6])\d{9}(?![\w-]|\.\d)/g, m => add(m.index, m.index + m[0].length, 'CCCD'));
      each(/(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])/g, m => add(m.index, m.index + m[0].length, 'SSN'));
      each(/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b/g, m => {
        const d = m[0].replace(/ /g, ''), n = (d.slice(4) + d.slice(0, 4)).replace(/[A-Z]/g, c => c.charCodeAt(0) - 55);
        let r = 0; for (const c of n) r = (r * 10 + +c) % 97;
        if (r === 1) add(m.index, m.index + m[0].length, 'IBAN');
      });
    }
    if (opt.phone) each(/(?<![\w.+-])\+[1-9]\d{0,2}(?:[ .-]?\(?\d{2,4}\)?){2,5}(?![\w-]|\.\d)/g, m => {
      const n = m[0].replace(/\D/g, '').length; if (n >= 9 && n <= 15) add(m.index, m.index + m[0].length, 'PHONE');
    });
    if (opt.host) each(/(?<![a-z0-9.-])(?:[a-z0-9-]+\.)+(?:internal|intranet|corp|lan|local)\b(?![\w(.-])/gi, m => {
      if (!/^(self|this)\./.test(m[0]) && !/^(host|gateway)\.docker\.internal$/i.test(m[0])) add(m.index, m.index + m[0].length, 'HOST');
    });
    if (opt.phone) each(/(?<![\w.+-])(?:\+84|84|0)[ .-]?[35789]\d(?:[ .-]?\d){7}(?![\w.-]*\d)/g, m => add(m.index, m.index + m[0].length, 'PHONE'));
    if (opt.card) each(/(?<![\w.-])[3-6]\d{3}(?:[ -]?\d){9,12}(?![\w-])/g, m => {
      if (luhn(m[0].replace(/\D/g, ''))) add(m.index, m.index + m[0].length, 'CARD');
    });
    if (opt.user) each(/(?:[A-Za-z]:(?:\\+|\/)Users(?:\\+|\/)|\/(?:home|Users)\/)([^\\/\s"'`<>:|*?$%{}]+)/g, m => {
      if (!/^(public|default|runner|node|app|ubuntu|root|user|username)$/i.test(m[1])) add(m.index + m[0].length - m[1].length, m.index + m[0].length, 'USERNAME');
    });
  }

  // ---------------------------------------------------------------- Tên công ty & thông tin nội bộ
  const ACCENTS = { a: 'aàáảãạăằắẳẵặâầấẩẫậ', e: 'eèéẻẽẹêềếểễệ', i: 'iìíỉĩị', o: 'oòóỏõọôồốổỗộơờớởỡợ', u: 'uùúủũụưừứửữự', y: 'yỳýỷỹỵ', d: 'dđ' };
  const plain = t => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/Đ/g, 'D');
  const LEGAL = /(^|\s)(cong ty|co phan|trach nhiem huu han|mot thanh vien|tap doan|tong cong ty|chi nhanh|tnhh|mtv|cp|ctcp|jsc|j\.s\.c|ltd|co|corp|corporation|inc|llc|company|group|joint stock|limited|holdings?)\.?,?(?=\s|$)/gi;
  const GENERIC = /(^|\s)(phan mem|cong nghe|giai phap|thuong mai|dich vu|dau tu|phat trien|san xuat|xuat nhap khau|xay dung|quoc te|viet nam|vietnam|thong tin|truyen thong|va|technology|technologies|software|solutions?|services?|systems?|digital|tech|global|international)(?=\s|$)/gi;

  /** Mọi cách viết của một tên: có/không dấu, dính liền, camelCase, snake_case, kebab-case. */
  function nameRegexes(name) {
    const full = plain(name).replace(/["'()]/g, ' ').replace(/\s+/g, ' ').trim();
    const strip = (t, re) => { let p; do { p = t; t = t.replace(re, ' ').replace(/[,&]/g, ' ').replace(/\s+/g, ' ').trim(); } while (t !== p); return t; };
    const core = strip(full, LEGAL) || full, legal = core !== full;
    const names = new Set([core]);
    if (legal) {
      const brand = strip(core, GENERIC);
      if (brand.replace(/\W/g, '').length >= 4 || (brand && !brand.includes(' ') && brand.length >= 3)) names.add(brand);
    }
    const out = [];
    for (const n of names) {
      const words = n.replace(/([a-z\d])([A-Z])/g, '$1 $2').split(/[\s_.-]+/).filter(Boolean), flat = words.join('');
      if (flat.length < 2) throw new Error('Tên quá ngắn: ' + name);
      if (flat.length <= 4 && /^[a-z\d]+$/i.test(flat)) out.push(shortName(flat));
      else out.push(new RegExp(words.map(w => [...w.toLowerCase()].map(c => (ACCENTS[c] ? '[' + ACCENTS[c] + ']' : escapeRe(c)) + '[\\u0300-\\u036f]*').join('')).join('[\\s_.-]{0,3}'), 'gi'));
    }
    const initials = core.split(' ').map(w => w[0]).join('').toUpperCase();
    if (legal && /^[A-Z\d]{3,}$/.test(initials)) out.push(shortName(initials, true));
    return out;
  }
  /** Tên ngắn (ACB): chỉ nhận khi đứng riêng trong từ hoặc trong tên biến. */
  function shortName(n, upperOnly) {
    const U = n.toUpperCase(), l = n.toLowerCase(), C = U[0] + l.slice(1);
    const up = '(?<![A-Z])' + U + '(?:(?![A-Z])|(?=[A-Z][a-z]))';
    return new RegExp(upperOnly ? up : up + '|(?<![A-Za-z])' + l + '(?![a-z])|(?<![A-Z])' + C + '(?![a-z])', 'g');
  }

  const DOMAIN = /(?<![\w.@-])(?:[a-z0-9-]+\.)+(?:vn|com|net|org|io|dev|app|co|cloud|ai|info|biz|asia|site|online|tech|xyz|me|edu|gov)(?![\w-]|\.\w|\()/gi;
  const PACKAGE = /^(com|org|net|vn|io|edu|gov|co|me|dev|app)\./i; // com.congty.app là package, không phải domain

  const INTERNAL = [
    [/(?:@author[ \t]*:?|\b(?:created|written|modified|reviewed|maintained|approved)[ \t]+by[ \t]*:?|\b(?:authors?|maintainers?)[ \t]*:|(?:người tạo|người viết|tác giả)[ \t]*:?)[ \t]+(?!(?:the|an?|this|using)\b)(?=[\p{L}\d])(?<v>[^|&?\[\]!\r\n*"'\x60<>{}()=;]{2,80})/giu, 'PERSON_INFO', true],
    [/(?:copyright[ \t]*(?:\(c\)|©)|©|\(c\)(?=[ \t]*\d{4})|copyright(?=[ \t]*(?:\d{4}|by\b|:)))[ \t:]*(?:\d{4}(?:[ \t]*[-–,][ \t]*(?:\d{4}|present))*)?[ \t,]*(?:by[ \t]+)?(?<v>[^\[\]\r\n*"'\x60<>{}=;]{2,100})/gi, 'COMPANY', true],
    [/\b(?:TODO|FIXME|HACK|XXX|NOTE)\((?<v>[\w.@ -]{2,40})\)/g, 'PERSON_INFO'],
    [/(?<![\w/-])(?!(?:UTF|SHA|SHA3|AES|RSA|ISO|RFC|MD|HTTP|TLS|SSL|CVE|CWE|GHSA|IEEE|ECMA|ES|WIN|CP|EC|ED|PBKDF|HMAC|GPT|ARM|X|IPV|BASE|COVID|LGPL|GPL|AGPL|MPL|BSD|CC|WINDOWS|KOI|EUC|SHIFT|UCS|LATIN|PKCS|DES|RC|BLAKE|FIPS|ANSI|USB|HDMI|MP|H|A|B|P|Q|T|HS|RS|PS)-)[A-Z][A-Z0-9]{1,9}-\d{2,6}(?![\w-])/g, 'TICKET'],
    [/(?<![\w\\:])\\\\(?:\\\\)?[A-Za-z][\w.-]+(?:\\{1,2}[\w.$ -]+)+/g, 'INTERNAL_PATH'],
    [/(?<![\w])[D-Zd-z]:(?:\\{1,2}|\/)(?:[^\s\\/"'\x60<>:|*?]+(?:\\{1,2}|\/))+[^\s\\/"'\x60<>:|*?]*/g, 'INTERNAL_PATH'],
    [/\bgit@[\w.-]+:[\w./~-]+/g, 'REPO'],
    [/\bhttps?:\/\/(?:[\w-]+\.)*(?:atlassian\.net|sharepoint\.com|slack\.com|notion\.(?:so|site)|visualstudio\.com|dev\.azure\.com|docs\.google\.com|drive\.google\.com|figma\.com|trello\.com|zalo\.me|t\.me|teams\.microsoft\.com|larksuite\.com|clickup\.com)\/[^\s"'\x60<>)]*/gi, 'INTERNAL_URL'],
  ];
  function scanInternal(text, add) {
    for (const [re, type, trim] of INTERNAL) for (const m of text.matchAll(re)) {
      let v = m.groups && m.groups.v !== undefined ? m.groups.v : m[0];
      const s = m.index + m[0].lastIndexOf(v);
      if (trim) { v = v.replace(/(?:[ \t.,/-]|all rights reserved)+$/i, ''); if (!/\p{L}{2}/u.test(v) || /^(notice|and|or|law|holder|owner|statement|license|info|the)\b/i.test(v)) continue; }
      add(s, s + v.length, type);
    }
  }

  // Tách comment và chuỗi theo ngôn ngữ
  function syntaxOf(path, text) {
    const n = baseName(path || '').toLowerCase(), e = (n.match(/\.(\w+)$/) || [])[1] || '';
    if (/^(html?|xml|xaml|svg|vue|svelte|md|csproj|config|plist)$/.test(e)) return { html: true };
    if (/^(css)$/.test(e)) return { block: true };
    if (/^(json|ipynb|csv|txt|log)$/.test(e)) return null;
    if (e === 'sql') return { block: true, line: ['--'] };
    if (e === 'lua') return { line: ['--'] };
    if (/^(py|pyw|rb|pl|r|sh|bash|zsh|ps1|ya?ml|toml|tf|ini|cfg|conf|properties|env)$/.test(e) || /^(\.env.*|dockerfile.*|makefile|gemfile|\.\w+rc|\.gitignore|\.dockerignore)$/.test(n)) return { line: /^(ini|cfg|conf)$/.test(e) ? ['#', ';'] : ['#'], hash: true, triple: true, block: e === 'tf' };
    if (e === 'php') return { block: true, line: ['//', '#'], hash: true };
    if (CODE_EXT.test(n)) return { block: true, line: ['//'], js: /^([cm]?[jt]sx?|vue)$/.test(e), rust: e === 'rs' };
    if (path) return null;
    if (/^\s*(def |class \w+.*:\s*$|from \w[\w.]* import|elif )/m.test(text) && !/[;{]\s*$/m.test(text)) return { line: ['#'], hash: true, triple: true };
    if (kindOf('', text) === 'code' || /[;{]\s*$/m.test(text) && /\/[/*]/.test(text)) return { block: true, line: ['//'], js: true };
    return { line: ['#'], hash: true };
  }
  const DIRECTIVE = /^[\s*!/]*(?:eslint|tslint|prettier|ts-|@ts-|@flow|jshint|istanbul|c8 |webpack|noqa|type:|pylint|mypy|pragma|nolint|go:|\+build|region|endregion|#|-\*-|coding[:=]|shellcheck|syntax=|frozen_string|sourceMappingURL|<reference|language=|noinspection|@(?:jsx|license|preserve)\b)/i;

  function scanSyntax(text, path, opt, add) {
    const syn = syntaxOf(path, text);
    if (!syn) return;
    const comment = (s, e) => {
      if (!opt.comments) return;
      const raw = text.slice(s, e);
      if (DIRECTIVE.test(raw) || !/[\p{L}\d]/u.test(raw)) return;
      const a = raw.search(/[^\s*!/#-]/), b = raw.replace(/[\s*/-]+$/, '').length;
      if (b > a) add(s + a, s + b, 'COMMENT');
    };
    const string = (s, e) => {
      if (!opt.strings || e - s < 2) return;
      const ls = text.lastIndexOf('\n', s - 1) + 1, before = text.slice(Math.max(ls, s - 200), s);
      if (/^\s*(?:import|from|export|using|#\s*include|package)\b|\brequire(?:_once)?\s*\(?\s*["'\x60]$|\bimport\s*\(\s*["'\x60]$/.test(before)) return;
      if (/[\p{L}\d]/u.test(text.slice(s, e)) && !isReference(text.slice(s, e))) add(s, e, 'STRING');
    };
    if (syn.html) {
      for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) comment(m.index + 4, m.index + 4 + m[1].length);
      for (const m of text.matchAll(/(<(script|style)\b[^>]*>)([\s\S]*?)<\/\2>/gi)) {
        const o = m.index + m[1].length, css = /style/i.test(m[2]);
        lex(m[3], css ? { block: true } : { block: true, line: ['//'], js: true }, (a, b) => comment(o + a, o + b), (a, b) => string(o + a, o + b));
      }
      return;
    }
    lex(text, syn, comment, string);
  }

  function lex(t, syn, comment, string) {
    const n = t.length;
    let last = ''; // ký tự có nghĩa gần nhất, để phân biệt regex với phép chia
    for (let i = 0; i < n;) {
      const c = t[i];
      if (syn.block && c === '/' && t[i + 1] === '*') {
        let e = t.indexOf('*/', i + 2); if (e < 0) e = n;
        comment(i + 2, e); i = e + 2; continue;
      }
      const mark = syn.line && syn.line.find(x => t.startsWith(x, i));
      if (mark && !(mark.length === 1 && i > 0 && !/\s/.test(t[i - 1])) && !(i === 0 && t[1] === '!')) {
        let e = t.indexOf('\n', i); if (e < 0) e = n;
        comment(i + mark.length, e); i = e; continue;
      }
      if (syn.triple && (t.startsWith('"""', i) || t.startsWith("'''", i))) {
        const q = t.slice(i, i + 3); let e = t.indexOf(q, i + 3); if (e < 0) e = n;
        (/^[=(,[{:]$/.test(last) && last !== ':' ? string : comment)(i + 3, e); i = e + 3; last = '"'; continue;
      }
      if (c === '\x60' && (syn.js || !syn.hash)) {
        let j = i + 1, seg = j;
        while (j < n && t[j] !== '\x60') {
          if (t[j] === '\\') j += 2;
          else if (syn.js && t[j] === '$' && t[j + 1] === '{') {
            string(seg, j); let d = 1; j += 2;
            while (j < n && d) { if (t[j] === '{') d++; else if (t[j] === '}') d--; j++; }
            seg = j;
          } else j++;
        }
        string(seg, Math.min(j, n)); i = j + 1; last = '"'; continue;
      }
      if (c === '"' || c === "'") {
        let j = i + 1;
        while (j < n && t[j] !== c && t[j] !== '\n') j += t[j] === '\\' ? 2 : 1;
        if (t[j] === c && !(syn.rust && c === "'" && j - i > 6)) { string(i + 1, j); i = j + 1; last = '"'; continue; }
        i++; continue;
      }
      if (syn.js && c === '/' && (!last || /[(,=:[!&|?{};+\-*%~^<>]/.test(last) || /\b(?:return|typeof|case|in|of|delete|void)\s*$/.test(t.slice(Math.max(0, i - 12), i)))) {
        let j = i + 1, cls = false;
        while (j < n && t[j] !== '\n' && (cls || t[j] !== '/')) { if (t[j] === '\\') j++; else if (t[j] === '[') cls = true; else if (t[j] === ']') cls = false; j++; }
        if (t[j] === '/') { i = j + 1; last = '"'; continue; }
      }
      if (!/\s/.test(c)) last = c;
      i++;
    }
  }

  // Những tên phổ biến, không phải của riêng công ty nào
  const PUBLIC = /^(google\w*|gmail|microsoft|apple|amazon\w*|aws|facebook|meta|github\w*|gitlab|bitbucket|apache|spring\w*|android\w*|jetbrains|kotlin\w*|oracle|java\w*|sun|mozilla|npmjs|nodejs|yarnpkg|unpkg|jsdelivr|cloudflare\w*|cdnjs|w3|w3schools|example|test|schema|schemas|xmlsoap|openxmlformats|python|pypi|pythonhosted|readthedocs|docker|stackoverflow|wikipedia|mit-license|opensource|creativecommons|gnu|fsf|json-schema|swagger|openapis|bootstrapcdn|jquery|reactjs|react|vuejs|angular\w*|typescriptlang|babeljs|eslint|fontawesome|gstatic|googleapis|youtube|twitter|x|linkedin|zalo|yahoo|outlook|hotmail|icloud|live|protonmail|sentry|stripe|paypal|openai|anthropic|azure|windows|nuget|maven|gradle|jackson|fasterxml|hibernate|junit|mockito|slf4j|lombok|projectlombok|squareup|reactivex|types|babel|vue|nestjs|storybook|testing-library|tanstack|system|company|yourcompany|mycompany|app|demo|localhost|com|org|net|vn|io|dev|rust-lang|crates|docs)$/i;

  /** Gợi ý những tên có thể là công ty / nội bộ mà người dùng chưa khai báo. */
  function suggest(files) {
    const found = new Map();
    const put = (name, why, path) => {
      name = (name || '').trim().replace(/[.,;]+$/, '');
      if (name.length < 3 || name.length > 80 || PUBLIC.test(name) || /REDACTED_|^\d+$/.test(name) || !/\p{L}{2}/u.test(name)) return;
      const k = plain(name).toLowerCase(), f = found.get(k) || { name, why, count: 0, path };
      f.count++; found.set(k, f);
    };
    const each = (t, re, why, path) => { for (const m of t.matchAll(re)) put(m[1], why, path); };
    const brand = host => { const p = host.toLowerCase().split('.'); while (p.length > 1 && /^(vn|com|net|org|io|dev|app|co|cloud|ai|info|biz|asia|site|online|tech|xyz|me|edu|gov|local|internal|corp|lan|intranet)$/.test(p[p.length - 1])) p.pop(); return p[p.length - 1]; };
    for (const { path, text } of files) {
      if (LOCK_FILE.test(path || '')) continue;
      each(text, /^\s*(?:package|namespace)\s+(?:(?:com|org|net|vn|io|edu|gov)\.(?:vn\.)?)?([A-Za-z]\w+)/gm, 'package / namespace', path);
      each(text, /Assembly(?:Company|Product|Copyright)\s*\(\s*"([^"]+)"/g, 'AssemblyInfo', path);
      each(text, /<(?:Company|Authors|Product|groupId)>(?:(?:com|org|net|vn|io)\.)?([^<.]+)/g, 'file dự án', path);
      for (const m of text.matchAll(INTERNAL[1][0])) if (!/^(notice|and|or|law|holder|owner|statement|license|info|the)\b/i.test(m.groups.v)) put(m.groups.v.replace(/\(c\)|all rights.*$/gi, '').replace(/^[\s\d,-]+/, ''), 'copyright', path);
      if (/package\.json$|composer\.json$/.test(path || '')) {
        each(text, /^\s{0,4}"name"\s*:\s*"@?([\w.-]+)/gm, 'tên package', path);
        each(text, /"author"\s*:\s*(?:\{\s*"name"\s*:\s*)?"([^"<(]+)/g, 'tác giả package', path);
      }
      for (const m of text.matchAll(/[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)) if (!/^(this|super|self)@/.test(m[0])) put(brand(m[1]), 'domain email', path);
      for (const m of text.matchAll(/\bhttps?:\/\/(?:[^\s/@"']*@)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)) if (!/^[\d.]+$/.test(m[1])) put(brand(m[1]), 'domain', path);
      each(text, /\bgit@[\w.-]+:([\w-]+)\//g, 'git remote', path);
    }
    return [...found.values()].sort((a, b) => b.count - a.count).slice(0, 60);
  }

  /** Những gì còn lại trong bản sạch mà con người nên đọc: domain lạ, câu tiếng Việt. */
  function review(files) {
    const out = [], seen = new Set();
    const put = (kind, text, path) => { const k = kind + text; if (!seen.has(k) && out.length < 500) { seen.add(k); out.push({ kind, text, path }); } };
    for (const { path, text } of files) {
      if (LOCK_FILE.test(path || '')) continue;
      for (const m of text.matchAll(/\bhttps?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)) if (!m[1].split('.').some(p => PUBLIC.test(p) && !/^(com|org|net|vn|io|dev|app|test|demo|docs|company)$/i.test(p))) put('Domain', m[1], path);
      for (const line of text.split('\n')) if (/[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]/i.test(line)) put('Chữ tiếng Việt', line.trim().slice(0, 160), path);
    }
    return out;
  }

  // ---------------------------------------------------------------- Ghép lại
  const PERSONAL = new Set(['EMAIL', 'IP', 'MAC', 'HOST', 'PHONE', 'CARD', 'CCCD', 'SSN', 'IBAN', 'UUID', 'URL', 'USERNAME', 'ID', 'INFRA', 'CUSTOM', 'COMPANY', 'TICKET', 'INTERNAL_PATH', 'INTERNAL_URL', 'REPO', 'COMMENT', 'STRING']);
  const RANK = { COMMENT: 9, STRING: 0, COMPANY: 0, TICKET: 0, CUSTOM: 0, INFRA: 0, ID: 0, PERSON_INFO: 0, UUID: 1, URL: 1, MAC: 1, USERNAME: 1, HOST: 1, IP: 1, PHONE: 1, RANDOM_STRING: 2, ENV_VALUE: 3, SECRET: 4 };
  const rank = t => (t in RANK ? RANK[t] : 5);
  const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  function scan(text, path, opt, custom, literals, ignore, groups) {
    const company = custom.filter(c => c.type === 'COMPANY');
    let raw = [];
    const add = (s, e, type) => { if (e > s && !ignore.has(text.slice(s, e)) && !/^REDACTED_[A-Z_]+_\d+$/.test(text.slice(s, e))) raw.push({ s, e, type }); };
    const kind = kindOf(path, text);
    for (const [type, re] of PROVIDERS)
      for (const m of text.matchAll(re)) {
        const v = m.groups && m.groups.v;
        // Header ở vế phải là biểu thức: authorization = headers.get(...)
        if (kind === 'code' && /^(AUTHORIZATION|NPM_TOKEN)$/.test(type) && v !== undefined && !/["'`]/.test(m[0]) && /^[A-Za-z_]\w*(?:\.\w+)*(?:\s*[([]|\s+=\s)/.test(v)) continue;
        if (kind === 'code' && type === 'AUTHORIZATION' && /^\w+\s*=\s*[A-Za-z_][\w.]*$/.test(m[0].trim())) continue;
        if (v !== undefined && (isReference(v) || /^\$\{[^}]*\}/.test(v))) continue;
        const s = m.index + (v === undefined ? 0 : m[0].lastIndexOf(v));
        add(s, s + (v === undefined ? m[0] : v).length, type);
      }
    for (const g of groups) if (g.force || !LOCK_FILE.test(path || '')) scanAssignments(text, kind, add, g);
    scanStructured(text, kind, add, groups);
    scanGeneral(text, path, opt, add);
    if (opt.internal) scanInternal(text, add);
    if (opt.comments || opt.strings) scanSyntax(text, path, opt, add);
    if (company.length) for (const m of text.matchAll(DOMAIN)) // che cả domain chứa tên công ty
      if (!PACKAGE.test(m[0]) && company.some(c => { c.re.lastIndex = 0; return c.re.test(m[0]); })) add(m.index, m.index + m[0].length, 'HOST');
    addLiterals(text, custom, literals, add);

    // Gộp các vùng chồng nhau: che hợp của chúng, lấy tên loại cụ thể nhất
    raw.sort((a, b) => a.s - b.s || b.e - a.e);
    const out = [];
    for (const r of raw) {
      const last = out[out.length - 1];
      if (last && r.s < last.e) {
        last.e = Math.max(last.e, r.e);
        if (rank(r.type) > rank(last.type)) last.type = r.type;
      } else out.push({ ...r });
    }
    // "SaoViet2": gộp chữ số theo sau, nếu không placeholder _1 sẽ thành _12 và khôi phục sai
    for (let i = 0; i < out.length; i++) {
      const stop = i + 1 < out.length ? out[i + 1].s : text.length;
      while (out[i].e < stop && /\d/.test(text[out[i].e])) out[i].e++;
    }
    return out.filter(r => !ignore.has(text.slice(r.s, r.e)));
  }

  function addLiterals(text, custom, literals, add) {
    for (const { re, type } of custom) {
      re.lastIndex = 0; // matchAll bắt đầu từ lastIndex còn sót lại của lần test() trước
      for (const m of text.matchAll(re)) add(m.index, m.index + m[0].length, type);
    }
    for (const [v, type] of literals)
      for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + v.length)) add(i, i + v.length, type);
  }

  function variants(v) {
    const out = [];
    try { const u = encodeURIComponent(v); if (u !== v) out.push(u); } catch (e) { /* ký tự lẻ không mã hóa được */ }
    let bin = ''; for (const b of new TextEncoder().encode(v)) bin += String.fromCharCode(b);
    out.push(btoa(bin).replace(/=+$/, ''));
    return out;
  }

  /**
   * files: [{path, text}] (path rỗng = văn bản dán vào)
   * Trả về { files: [{path, originalPath, text, segments}], findings, map }
   * segments: [{t: chuỗi, f?: finding}] để giao diện tô màu.
   */
  async function process(files, settings, onProgress) {
    // company: tên công ty / sản phẩm / người, tự nhận mọi cách viết
    // custom: từ / mẫu* / /regex/ cần che; keys: tên biến cần che giá trị; ignore: giá trị cụ thể; allow: như custom nhưng để KHÔNG che
    const { options, company = [], custom = [], keys = [], ignore = [], allow = [], seed = {} } = settings || {};
    // seed: bảng khôi phục của lần trước, để giá trị cũ giữ nguyên placeholder cũ
    const opt = { ...DEFAULT_OPTIONS, ...options };
    const terms = [...custom].sort((a, b) => b.length - a.length).map(r => compileRule(r)).filter(Boolean).map(re => ({ re, type: 'CUSTOM' }));
    for (const n of company) if (n.trim()) for (const re of nameRegexes(n)) terms.push({ re, type: 'COMPANY' });
    const ignored = new Set(ignore), allowed = allow.map(r => compileRule(r, true)).filter(Boolean);
    const ign = { has: v => ignored.has(v) || allowed.some(re => { re.lastIndex = 0; return re.test(v); }) };
    const groups = [keyGroup(keys), ...GROUPS.filter(g => !g.opt || opt[g.opt])].filter(Boolean);
    const tick = async (i) => { if (onProgress && i % 20 === 0) { onProgress(i, files.length * 2); await new Promise(r => setTimeout(r)); } };

    // Lượt 1: gom secret; secret đủ đặc trưng sẽ được che ở MỌI nơi nó xuất hiện
    const literals = new Map(), taken = new Set();
    for (let i = 0; i < files.length; i++) {
      await tick(i);
      const { text, path } = files[i];
      for (const m of text.matchAll(/REDACTED_[A-Z_]+_\d+/g)) taken.add(m[0]);
      for (const r of scan(text, path, opt, terms, [], ign, groups)) {
        const v = text.slice(r.s, r.e);
        if (!PERSONAL.has(r.type) && v.length >= 8 && v.length < 5000 && !/^[\w./:-]*:\/\//.test(v)
          && (r.type === 'PERSON_INFO' ? /^\p{L}[\p{L}\d,.'/-]*(?: [\p{L}\d,.'/-]+)+$/u.test(v) || /^\d+$/.test(v) : /\d/.test(v) && /[A-Za-z]/.test(v) || /[!@#$%^&*]/.test(v) && !/\s/.test(v))) {
          literals.set(v, r.type);
          // Cùng secret nhưng đã mã hóa URL hoặc base64
          if (r.type !== 'PERSON_INFO' && v.length < 500) for (const x of variants(v)) if (!literals.has(x)) literals.set(x, r.type);
        }
      }
    }

    // Lượt 2: thay thế, cùng giá trị -> cùng placeholder
    const byValue = new Map(), counters = {};
    for (const [placeholder, value] of Object.entries(seed)) {
      taken.add(placeholder);
      byValue.set(value, { placeholder, type: placeholder.slice(9).replace(/_\d+$/, ''), value, count: 0, files: new Set() });
    }
    const findingFor = (value, type) => {
      let f = byValue.get(value);
      if (!f) {
        let name;
        do { counters[type] = (counters[type] || 0) + 1; name = `REDACTED_${type}_${counters[type]}`; } while (taken.has(name));
        byValue.set(value, f = { placeholder: name, type, value, count: 0, files: new Set() });
      }
      return f;
    };
    const out = [];
    for (let i = 0; i < files.length; i++) {
      await tick(files.length + i);
      const { text, path } = files[i];
      const segments = []; let pos = 0;
      for (const r of scan(text, path, opt, terms, literals, ign, groups)) {
        const f = findingFor(text.slice(r.s, r.e), r.type);
        f.count++; f.files.add(path);
        if (r.s > pos) segments.push({ t: text.slice(pos, r.s) });
        segments.push({ t: f.placeholder, f });
        pos = r.e;
      }
      if (pos < text.length) segments.push({ t: text.slice(pos) });

      // Tên file cũng có thể lộ tên công ty / khách hàng
      let newPath = path || '';
      const hits = [];
      addLiterals(newPath, terms, literals, (s, e, type) => { if (!ign.has(newPath.slice(s, e))) hits.push({ s, e, type }); });
      hits.sort((a, b) => a.s - b.s || b.e - a.e);
      let p = 0, np = '';
      for (const h of hits) { if (h.s < p) continue; while (/\d/.test(newPath[h.e] || '')) h.e++; const f = findingFor(newPath.slice(h.s, h.e), h.type); f.count++; f.files.add(path); np += newPath.slice(p, h.s) + f.placeholder; p = h.e; }
      newPath = np + newPath.slice(p);

      out.push({ path: newPath, originalPath: path, text: segments.map(s => s.t).join(''), segments });
    }
    const all = [...byValue.values()], findings = all.filter(f => f.count).map(f => ({ ...f, files: [...f.files] }));
    // segments trỏ tới bản gốc trong byValue; giao diện chỉ cần placeholder/type/value
    return { files: out, findings, map: Object.fromEntries(all.map(f => [f.placeholder, f.value])) };
  }

  /** Trả secret thật về chỗ placeholder (dùng cho kết quả AI đưa lại). */
  function restore(text, map) {
    return text.replace(/REDACTED_[A-Z_]+_\d+/g, p => (Object.prototype.hasOwnProperty.call(map, p) ? map[p] : p));
  }

  return { process, restore, suggest, review, MAX_LEVEL, skipReason, decode, DEFAULT_OPTIONS, SKIP_DIRS };
});

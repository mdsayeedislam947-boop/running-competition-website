// Running Competition Registration — zero-dependency Node.js server.
// Data lives in ./data/data.json and uploaded Aadhaar files in ./data/uploads/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DATA_FILE = path.join(DATA_DIR, 'data.json');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

function defaultData() {
  return {
    settings: {
      competitionName: 'Running Competition',
      date: '', venue: '', categories: ['5 KM', '10 KM'],
      fee: 200, upiId: '', open: false, qrFile: null,
    },
    organizer: null, // {salt, hash}
    registrations: [],
    nextNumber: 1,
  };
}
let db;
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
catch { db = defaultData(); }
function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

const sessions = new Map(); // token -> expiry
function hashPassword(pw, salt) {
  return crypto.scryptSync(String(pw), salt, 64).toString('hex');
}
function checkPassword(pw) {
  if (!db.organizer) return false;
  const h = hashPassword(pw, db.organizer.salt);
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(db.organizer.hash));
}
function isAuthed(req) {
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/session=([a-f0-9]+)/);
  if (!m) return false;
  const exp = sessions.get(m[1]);
  return !!exp && exp > Date.now();
}
function sessionCookie(res) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, Date.now() + 7 * 24 * 3600 * 1000);
  res.setHeader('Set-Cookie',
    `session=${token}; HttpOnly; Path=/; Max-Age=${7 * 24 * 3600}; SameSite=Lax`);
}

function send(res, code, body, type = 'application/json') {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  res.writeHead(code, { 'Content-Type': type, 'Content-Length': buf.length });
  res.end(buf);
}
function sendJson(res, code, obj) { send(res, code, JSON.stringify(obj)); }
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > 15 * 1024 * 1024) { reject(new Error('File too big (max ~10 MB)')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); }
      catch { reject(new Error('Bad request')); }
    });
    req.on('error', reject);
  });
}
const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const maskAadhaar = a => 'XXXX XXXX ' + String(a).slice(-4);

function publicSettings() {
  const s = db.settings;
  return { ...s, organizerSet: !!db.organizer, hasQr: !!s.qrFile };
}
// Returns error string or '' ; saves uploaded organizer QR image if present.
function applyQrUpload(b) {
  const q = b && b.qrImage;
  if (!q || !q.dataBase64) return '';
  const type = String(q.type || '');
  if (!/^image\/(jpeg|png|webp)$/.test(type))
    return 'Payment QR photo (JPG/PNG) hona chahiye.';
  const buf = Buffer.from(String(q.dataBase64), 'base64');
  if (!buf.length || buf.length > 10 * 1024 * 1024)
    return 'Payment QR image 10 MB se chhoti rakho.';
  const ext = type.split('/')[1].replace('jpeg', 'jpg');
  const fileName = 'payment-qr.' + ext;
  fs.writeFileSync(path.join(DATA_DIR, fileName), buf);
  db.settings.qrFile = { fileName, type };
  return '';
}
function openCheck(settings) {
  if (!settings.open) return '';
  if (!UPI_RE.test(settings.upiId))
    return 'Registration open karne se pehle sahi UPI ID dalo (jaise name@okhdfcbank).';
  if (!settings.qrFile)
    return 'Registration open karne se pehle apna Payment QR code upload karo (compulsory hai).';
  return '';
}
function cleanSettings(input, base) {
  const s = { ...base };
  if (typeof input.competitionName === 'string' && input.competitionName.trim())
    s.competitionName = input.competitionName.trim().slice(0, 80);
  if (typeof input.date === 'string') s.date = input.date.slice(0, 40);
  if (typeof input.venue === 'string') s.venue = input.venue.trim().slice(0, 120);
  if (Array.isArray(input.categories)) {
    const cats = input.categories.map(c => String(c).trim()).filter(Boolean).slice(0, 12);
    if (cats.length) s.categories = cats;
  }
  const fee = Number(input.fee);
  if (Number.isFinite(fee) && fee >= 0 && fee <= 100000) s.fee = Math.round(fee);
  if (typeof input.upiId === 'string') s.upiId = input.upiId.trim().slice(0, 80);
  if (typeof input.open === 'boolean') s.open = input.open;
  return s;
}
const UPI_RE = /^[\w.\-]{2,}@[a-zA-Z][\w.\-]*$/;

function slipData(r) {
  return {
    id: r.id, name: r.name, age: r.age, gender: r.gender, fatherName: r.fatherName,
    mobile: r.mobile, aadhaarMasked: maskAadhaar(r.aadhaar), address: r.address,
    category: r.category, fit: r.fit, fee: r.fee, utr: r.utr, status: r.status,
    createdAt: r.createdAt, settings: publicSettings(),
  };
}

function slipHtml(r, opts = {}) {
  const s = db.settings;
  const statusText = r.status === 'verified' ? 'Payment Verified ✓'
    : r.status === 'rejected' ? 'Payment Rejected — organizer se sampark karein'
    : 'Payment Verification Pending';
  const statusColor = r.status === 'verified' ? '#15803d'
    : r.status === 'rejected' ? '#b91c1c' : '#b45309';
  const rows = [
    ['Bib / Registration No.', r.id], ['Name', r.name], ['Father Name', r.fatherName],
    ['Age / Gender', `${r.age} / ${r.gender}`], ['Mobile', r.mobile],
    ['Aadhaar', opts.full ? r.aadhaar : maskAadhaar(r.aadhaar)],
    ['Address', r.address], ['Category', r.category], ['Fit/Unfit', r.fit],
    ['Rules', 'I will obey all competition rules ✓'],
    ['Entry Fee', '₹' + r.fee], ['Transaction ID (UTR)', r.utr],
    ['Status', statusText],
  ].map(([k, v]) => `<tr><td class="k">${esc(k)}</td><td>${esc(v)}</td></tr>`).join('');
  const aadhaarImg = opts.full && r.aadhaarFile && r.aadhaarFile.type.startsWith('image/')
    ? `<p><b>Aadhaar Card:</b><br><img src="/api/aadhaar-file?id=${r.id}" style="max-width:100%;border:1px solid #ccc"></p>`
    : opts.full && r.aadhaarFile
      ? `<p><b>Aadhaar File:</b> <a href="/api/aadhaar-file?id=${r.id}">Open / Download</a></p>` : '';
  const payImg = opts.full && r.paymentScreenshot
    ? `<p><b>Payment Screenshot:</b><br><img src="/api/payment-file?id=${r.id}" style="max-width:100%;border:1px solid #ccc"></p>` : '';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${opts.full ? 'Registration Form' : 'Slip'} ${esc(r.id)}</title>
<style>
body{font-family:system-ui,Arial,sans-serif;margin:0;background:#f3f4f6;color:#111}
.wrap{max-width:560px;margin:0 auto;padding:16px}
.card{background:#fff;border:2px solid #111;border-radius:12px;padding:20px}
h1{font-size:22px;margin:0 0 4px;text-align:center}
.sub{text-align:center;color:#444;margin:0 0 6px}
.bib{text-align:center;font-size:30px;font-weight:800;margin:10px 0}
.status{text-align:center;font-weight:700;color:${statusColor};border:2px solid ${statusColor};
 border-radius:8px;padding:8px;margin:10px 0}
table{width:100%;border-collapse:collapse}
td{border-bottom:1px solid #e5e7eb;padding:8px 6px;vertical-align:top;word-break:break-word}
td.k{font-weight:700;width:42%;color:#374151}
.btns{margin:16px 0;display:grid;gap:10px}
button,a.btn{display:block;text-align:center;background:#15803d;color:#fff;border:0;
 padding:14px;border-radius:10px;font-size:17px;font-weight:700;text-decoration:none;cursor:pointer}
a.btn.blue{background:#1d4ed8} button.grey{background:#374151}
.hint{color:#555;font-size:14px;text-align:center}
.sig{display:flex;justify-content:space-between;margin-top:36px;color:#374151}
@media print{.btns,.hint{display:none}body{background:#fff}.card{border:1px solid #000}}
</style></head><body><div class="wrap">
<div class="card" id="card">
<h1>${esc(s.competitionName)}</h1>
<p class="sub">${esc(s.date)}${s.date && s.venue ? ' • ' : ''}${esc(s.venue)}</p>
<p class="sub">${opts.full ? 'Registration Form' : 'Registration Slip'}</p>
<div class="bib">${esc(r.id)}</div>
<div class="status">${esc(statusText)}</div>
<table>${rows}</table>
${aadhaarImg}
${payImg}
<div class="sig"><span>Runner Sign: ______</span><span>Organizer Sign: ______</span></div>
</div>
<div class="btns">
<button onclick="downloadPng()">⬇ Download ${opts.full ? 'Form' : 'Slip'} (PNG)</button>
<button class="grey" onclick="sharePng()">Save to Phone / Share</button>
<button class="grey" onclick="window.print()">Print / Save PDF</button>
<a class="btn blue" href="/">Home</a>
</div>
<p class="hint">Download na ho to: slip ki photo par long-press (dabakar rakho) → "Download image" / "Save to Photos".<br>
WhatsApp ke andar khula hai to pehle ⋮ → Open in Chrome karo.</p>
</div>
<script>
var LINES=${JSON.stringify([
    s.competitionName, [s.date, s.venue].filter(Boolean).join(' • '),
    (opts.full ? 'Registration Form ' : 'Registration Slip ') + r.id, statusText,
    'Name: ' + r.name, 'Father: ' + r.fatherName, 'Age/Gender: ' + r.age + ' / ' + r.gender,
    'Mobile: ' + r.mobile, 'Aadhaar: ' + (opts.full ? r.aadhaar : maskAadhaar(r.aadhaar)),
    'Address: ' + r.address, 'Category: ' + r.category, 'Fit: ' + r.fit,
    'Fee: Rs.' + r.fee, 'UTR: ' + r.utr, 'Rules: Obey all rules OK',
  ])};
function makeCanvas(){
  var c=document.createElement('canvas');c.width=900;c.height=120+LINES.length*52;
  var x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);
  x.strokeStyle='#111';x.lineWidth=6;x.strokeRect(8,8,c.width-16,c.height-16);
  x.fillStyle='#111';x.textAlign='center';
  LINES.forEach(function(t,i){
    x.font=(i<4?'bold ':'')+(i===2?40:30)+'px Arial';
    x.fillText(t,c.width/2,80+i*52,c.width-60);
  });
  return c;
}
function downloadPng(){
  makeCanvas().toBlob(function(b){
    var a=document.createElement('a');
    a.href=URL.createObjectURL(b);a.download='${esc(r.id)}-${opts.full ? 'form' : 'slip'}.png';
    document.body.appendChild(a);a.click();a.remove();
    setTimeout(function(){URL.revokeObjectURL(a.href)},4000);
  },'image/png');
}
function sharePng(){
  makeCanvas().toBlob(function(b){
    var f=new File([b],'${esc(r.id)}-${opts.full ? 'form' : 'slip'}.png',{type:'image/png'});
    if(navigator.canShare&&navigator.canShare({files:[f]})){
      navigator.share({files:[f],title:'${esc(r.id)}'}).catch(function(){});
    }else{downloadPng();}
  },'image/png');
}
</script></body></html>`;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;

    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      return send(res, 200, fs.readFileSync(path.join(ROOT, 'public', 'index.html')), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/qrcode.js') {
      return send(res, 200, fs.readFileSync(path.join(ROOT, 'public', 'qrcode.js')), 'text/javascript; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/payment-qr') {
      const q = db.settings.qrFile;
      if (!q) return sendJson(res, 404, { error: 'QR upload nahi hua hai.' });
      const fp = path.join(DATA_DIR, path.basename(q.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'QR nahi mila.' });
      return send(res, 200, fs.readFileSync(fp), q.type);
    }
    if (req.method === 'GET' && p === '/api/state') {
      return sendJson(res, 200, { settings: publicSettings(), loggedIn: isAuthed(req) });
    }

    if (req.method === 'POST' && p === '/api/setup') {
      if (db.organizer) return sendJson(res, 400, { error: 'Organizer password already set. Login karo.' });
      const b = await readBody(req);
      if (!b.password || String(b.password).length < 4)
        return sendJson(res, 400, { error: 'Password kam se kam 4 character ka rakho.' });
      db.settings = cleanSettings(b.settings || {}, db.settings);
      const qrErr = applyQrUpload(b);
      if (qrErr) return sendJson(res, 400, { error: qrErr });
      const openErr = openCheck(db.settings);
      if (openErr) return sendJson(res, 400, { error: openErr });
      const salt = crypto.randomBytes(16).toString('hex');
      db.organizer = { salt, hash: hashPassword(b.password, salt) };
      save(); sessionCookie(res);
      return sendJson(res, 200, { ok: true, settings: publicSettings() });
    }
    if (req.method === 'POST' && p === '/api/login') {
      const b = await readBody(req);
      if (!checkPassword(b.password || ''))
        return sendJson(res, 401, { error: 'Galat password.' });
      sessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/logout') {
      const m = (req.headers.cookie || '').match(/session=([a-f0-9]+)/);
      if (m) sessions.delete(m[1]);
      res.setHeader('Set-Cookie', 'session=; HttpOnly; Path=/; Max-Age=0');
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/change-password') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const b = await readBody(req);
      if (!checkPassword(b.oldPassword || ''))
        return sendJson(res, 401, { error: 'Purana password galat hai.' });
      if (!b.newPassword || String(b.newPassword).length < 4)
        return sendJson(res, 400, { error: 'Naya password kam se kam 4 character ka rakho.' });
      const salt = crypto.randomBytes(16).toString('hex');
      db.organizer = { salt, hash: hashPassword(b.newPassword, salt) };
      save();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/settings') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const b = await readBody(req);
      const prevQr = db.settings.qrFile;
      const next = cleanSettings(b.settings || b, db.settings);
      db.settings = next;
      const qrErr = applyQrUpload(b);
      if (qrErr) { db.settings.qrFile = prevQr; return sendJson(res, 400, { error: qrErr }); }
      const openErr = openCheck(db.settings);
      if (openErr) return sendJson(res, 400, { error: openErr });
      save();
      return sendJson(res, 200, { ok: true, settings: publicSettings() });
    }

    if (req.method === 'POST' && p === '/api/register') {
      const s = db.settings;
      if (!s.open) return sendJson(res, 400, { error: 'Registration abhi band hai (closed).' });
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const fatherName = String(b.fatherName || '').trim();
      const mobile = String(b.mobile || '').replace(/\D/g, '').slice(-10);
      const aadhaar = String(b.aadhaar || '').replace(/\D/g, '');
      const address = String(b.address || '').trim();
      const age = Number(b.age);
      const gender = ['Male', 'Female', 'Other'].includes(b.gender) ? b.gender : '';
      const category = s.categories.includes(b.category) ? b.category : '';
      const utr = String(b.utr || '').trim();
      if (!name) return sendJson(res, 400, { error: 'Name dalo.' });
      if (!fatherName) return sendJson(res, 400, { error: 'Father name dalo.' });
      if (!Number.isInteger(age) || age < 5 || age > 100)
        return sendJson(res, 400, { error: 'Sahi Age dalo.' });
      if (!gender) return sendJson(res, 400, { error: 'Gender chuno.' });
      if (mobile.length !== 10) return sendJson(res, 400, { error: 'Sahi 10-digit Mobile number dalo.' });
      if (aadhaar.length !== 12) return sendJson(res, 400, { error: 'Aadhaar number 12 digit ka hona chahiye.' });
      if (!address) return sendJson(res, 400, { error: 'Address dalo.' });
      if (!category) return sendJson(res, 400, { error: 'Category chuno.' });
      if (b.fit !== 'Fit') return sendJson(res, 400, { error: 'Sirf Fit runner hi register kar sakta hai.' });
      if (b.rules !== true) return sendJson(res, 400, { error: '"I will obey all competition rules" par tick karo.' });
      if (!utr || utr.length < 6) return sendJson(res, 400, { error: 'Payment ka Transaction ID (UTR) dalna compulsory hai.' });
      const pf = b.paymentScreenshot;
      let payBuf = null, payType = '';
      if (pf && pf.dataBase64) {
        payType = String(pf.type || '');
        if (!/^image\/(jpeg|png|webp)$/.test(payType))
          return sendJson(res, 400, { error: 'Payment screenshot photo (JPG/PNG) hona chahiye.' });
        payBuf = Buffer.from(String(pf.dataBase64), 'base64');
        if (!payBuf.length || payBuf.length > 10 * 1024 * 1024)
          return sendJson(res, 400, { error: 'Payment screenshot 10 MB se chhota rakho.' });
      }
      if (!payBuf)
        return sendJson(res, 400, { error: 'Payment screenshot upload karna compulsory hai.' });
      const f = b.aadhaarFile;
      if (!f || !f.dataBase64) return sendJson(res, 400, { error: 'Aadhaar card ki photo/PDF upload karo.' });
      const type = String(f.type || '');
      if (!/^(image\/(jpeg|png|webp)|application\/pdf)$/.test(type))
        return sendJson(res, 400, { error: 'Aadhaar file photo (JPG/PNG) ya PDF honi chahiye.' });
      const buf = Buffer.from(String(f.dataBase64), 'base64');
      if (!buf.length || buf.length > 10 * 1024 * 1024)
        return sendJson(res, 400, { error: 'Aadhaar file 10 MB se chhoti rakho.' });
      if (utr && db.registrations.some(r => r.utr && r.utr.toLowerCase() === utr.toLowerCase()))
        return sendJson(res, 400, { error: 'Ye Transaction ID pehle use ho chuka hai.' });
      if (db.registrations.some(r => r.aadhaar === aadhaar))
        return sendJson(res, 400, { error: 'Is Aadhaar se registration pehle ho chuka hai.' });

      const id = 'RC-' + String(db.nextNumber++).padStart(4, '0');
      const ext = type === 'application/pdf' ? 'pdf' : type.split('/')[1].replace('jpeg', 'jpg');
      const fileName = id + '.' + ext;
      fs.writeFileSync(path.join(UPLOAD_DIR, fileName), buf);
      let paymentScreenshot = null;
      if (payBuf) {
        const pext = payType.split('/')[1].replace('jpeg', 'jpg');
        const pName = id + '-payment.' + pext;
        fs.writeFileSync(path.join(UPLOAD_DIR, pName), payBuf);
        paymentScreenshot = { fileName: pName, type: payType };
      }
      const reg = {
        id, name, fatherName, age, gender, mobile, aadhaar, address, category,
        fit: 'Fit', rules: true, fee: s.fee, utr, status: 'pending',
        aadhaarFile: { fileName, type, originalName: String(f.name || fileName).slice(0, 100) },
        paymentScreenshot,
        createdAt: new Date().toISOString(),
      };
      db.registrations.push(reg); save();
      return sendJson(res, 200, { ok: true, slip: slipData(reg), slipUrl: `/slip/${id}?phone=${mobile}` });
    }

    if (req.method === 'GET' && p === '/api/slip') {
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || r.mobile !== String(url.searchParams.get('phone') || '').replace(/\D/g, '').slice(-10))
        return sendJson(res, 404, { error: 'Registration nahi mila. ID aur mobile check karo.' });
      return sendJson(res, 200, { slip: slipData(r), slipUrl: `/slip/${r.id}?phone=${r.mobile}` });
    }
    const slipMatch = p.match(/^\/slip\/(RC-\d+)$/);
    if (req.method === 'GET' && slipMatch) {
      const r = db.registrations.find(x => x.id === slipMatch[1]);
      if (!r || r.mobile !== String(url.searchParams.get('phone') || '').replace(/\D/g, '').slice(-10))
        return send(res, 404, '<h2>Slip nahi mili. Registration ID aur mobile check karo.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      return send(res, 200, slipHtml(r), 'text/html; charset=utf-8');
    }

    // ---- Organizer only ----
    const formMatch = p.match(/^\/form\/(RC-\d+)$/);
    if (req.method === 'GET' && formMatch) {
      if (!isAuthed(req)) return send(res, 401, '<h2>Organizer login karo pehle.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      const r = db.registrations.find(x => x.id === formMatch[1]);
      if (!r) return send(res, 404, '<h2>Registration nahi mila.</h2>', 'text/html; charset=utf-8');
      return send(res, 200, slipHtml(r, { full: true }), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/forms/all') {
      if (!isAuthed(req)) return send(res, 401, '<h2>Organizer login karo pehle.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      const pages = db.registrations.map(r =>
        slipHtml(r, { full: true }).replace(/<div class="btns">[\s\S]*?<\/div>/, '')
      ).join('<div style="page-break-after:always"></div>');
      return send(res, 200, pages || '<h2>Koi registration nahi hai.</h2>', 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/registrations') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      return sendJson(res, 200, { registrations: db.registrations, settings: publicSettings() });
    }
    if (req.method === 'GET' && p === '/api/aadhaar-file') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || !r.aadhaarFile) return sendJson(res, 404, { error: 'File nahi mili.' });
      const fp = path.join(UPLOAD_DIR, path.basename(r.aadhaarFile.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'File nahi mili.' });
      res.setHeader('Content-Disposition', `inline; filename="${r.aadhaarFile.fileName}"`);
      return send(res, 200, fs.readFileSync(fp), r.aadhaarFile.type);
    }
    if (req.method === 'GET' && p === '/api/payment-file') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || !r.paymentScreenshot) return sendJson(res, 404, { error: 'Screenshot nahi mila.' });
      const fp = path.join(UPLOAD_DIR, path.basename(r.paymentScreenshot.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'Screenshot nahi mila.' });
      res.setHeader('Content-Disposition', `inline; filename="${r.paymentScreenshot.fileName}"`);
      return send(res, 200, fs.readFileSync(fp), r.paymentScreenshot.type);
    }
    if (req.method === 'GET' && p === '/api/csv') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const head = ['Bib', 'Name', 'Father Name', 'Age', 'Gender', 'Mobile', 'Aadhaar',
        'Address', 'Category', 'Fit', 'Rules', 'Fee', 'UTR', 'Payment Screenshot', 'Status', 'Date'];
      const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
      const lines = [head.map(q).join(',')].concat(db.registrations.map(r =>
        [r.id, r.name, r.fatherName, r.age, r.gender, r.mobile, r.aadhaar, r.address,
         r.category, r.fit, 'Yes', r.fee, r.utr, r.paymentScreenshot ? 'Yes' : 'No', r.status, r.createdAt].map(q).join(',')));
      res.setHeader('Content-Disposition', 'attachment; filename="registrations.csv"');
      return send(res, 200, '﻿' + lines.join('\r\n'), 'text/csv; charset=utf-8');
    }
    if (req.method === 'POST' && p === '/api/verify') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const b = await readBody(req);
      const r = db.registrations.find(x => x.id === b.id);
      if (!r) return sendJson(res, 404, { error: 'Registration nahi mila.' });
      if (!['verified', 'rejected', 'pending'].includes(b.status))
        return sendJson(res, 400, { error: 'Galat status.' });
      r.status = b.status; save();
      return sendJson(res, 200, { ok: true, id: r.id, status: r.status });
    }
    if (req.method === 'POST' && p === '/api/delete') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Login karo pehle.' });
      const b = await readBody(req);
      const i = db.registrations.findIndex(x => x.id === b.id);
      if (i < 0) return sendJson(res, 404, { error: 'Registration nahi mila.' });
      const [r] = db.registrations.splice(i, 1);
      if (r.aadhaarFile) {
        try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(r.aadhaarFile.fileName))); } catch {}
      }
      if (r.paymentScreenshot) {
        try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(r.paymentScreenshot.fileName))); } catch {}
      }
      save();
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (e) {
    return sendJson(res, 500, { error: e.message || 'Server error' });
  }
});
server.listen(PORT, () => console.log('Running Competition website on port ' + PORT));

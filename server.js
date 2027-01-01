// Running Competition Registration — zero-dependency Node.js server.
// Data lives in ./data/data.json and uploaded Aadhaar files in ./data/uploads/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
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
const settingsSessions = new Map();
function isSettingsAuthed(req) {
  const m = (req.headers.cookie || '').match(/ssession=([a-f0-9]+)/);
  if (!m) return false;
  const exp = settingsSessions.get(m[1]);
  return !!exp && exp > Date.now();
}
function checkSettingsPassword(pw) {
  if (!db.settingsAuth) return false;
  const h = hashPassword(pw, db.settingsAuth.salt);
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(db.settingsAuth.hash));
}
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

// Minimal .xlsx writer (zero dependencies): stored-zip of OOXML parts.
const CRC_TABLE = (() => {
  const t = [];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function zipStore(files) {
  const parts = []; const central = []; let offset = 0;
  for (const [name, content] of files) {
    const nameBuf = Buffer.from(name);
    const data = Buffer.from(content);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034B50, 0); local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8); // stored
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    parts.push(local, nameBuf, data);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014B50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6);
    cen.writeUInt16LE(0x0800, 8); cen.writeUInt16LE(0, 10);
    cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(data.length, 20); cen.writeUInt32LE(data.length, 24);
    cen.writeUInt16LE(nameBuf.length, 28);
    cen.writeUInt32LE(offset, 42);
    central.push(cen, nameBuf);
    offset += local.length + nameBuf.length + data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054B50, 0);
  end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBuf.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, centralBuf, end]);
}
function buildXlsx(head, rows, photos = []) {
  const colName = i => { let s = ''; i++; while (i) { const m = (i - 1) % 26; s = String.fromCharCode(65 + m) + s; i = (i - 1 - m) / 26; } return s; };
  const cell = (v, r, c, header) => {
    const ref = colName(c) + r;
    const style = header ? ' s="1"' : '';
    if (typeof v === 'number' && Number.isFinite(v)) return `<c r="${ref}"${style}><v>${v}</v></c>`;
    return `<c r="${ref}" t="inlineStr"${style}><is><t xml:space="preserve">${esc(v)}</t></is></c>`;
  };
  const widths = [12, 22, 22, 8, 10, 16, 16, 34, 10, 10, 22, 13, 14, 22];
  const cols = head.map((_, i) => `<col min="${i + 1}" max="${i + 1}" width="${widths[i] || 16}" customWidth="1"/>`).join('');
  const sheetRows = [head].concat(rows).map((row, ri) =>
    `<row r="${ri + 1}"${ri ? ' ht="118" customHeight="1"' : ''}>${row.map((v, ci) => cell(ri && ci === head.indexOf('Photo') && photos[ri - 1] ? '' : v, ri + 1, ci, ri === 0)).join('')}</row>`).join('');
  const lastRef = colName(head.length - 1) + (rows.length + 1);
  const sheet = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>${cols}</cols><sheetData>${sheetRows}</sheetData><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/><pageMargins left="0.25" right="0.25" top="0.4" bottom="0.4"/><printOptions horizontalCentered="1"/><autoFilter ref="A1:${lastRef}"/>${photos.some(Boolean) ? '<drawing r:id="rId1"/>' : ''}</worksheet>`;
  const media = [];
  const anchors = [];
  photos.forEach((ph, i) => {
    if (!ph) return;
    const n = media.length + 1;
    media.push([`xl/media/image${n}.${ph.ext}`, ph.buf]);
    anchors.push(`<xdr:oneCellAnchor><xdr:from><xdr:col>${head.indexOf('Photo')}</xdr:col><xdr:colOff>47625</xdr:colOff><xdr:row>${i + 1}</xdr:row><xdr:rowOff>47625</xdr:rowOff></xdr:from><xdr:ext cx="${82 * 9525}" cy="${105 * 9525}"/><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="${n + 1}" name="Runner Photo ${i + 1}"/><xdr:cNvPicPr><a:picLocks noChangeAspect="1"/></xdr:cNvPicPr></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rId${n}"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill><xdr:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${82 * 9525}" cy="${105 * 9525}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></xdr:spPr></xdr:pic><xdr:clientData/></xdr:oneCellAnchor>`);
  });
  const drawing = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">${anchors.join('')}</xdr:wsDr>`;
  const drawingRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${media.map((m, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/${m[0].split('/').pop()}"/>`).join('')}</Relationships>`;
  return zipStore([
    ['[Content_Types].xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="jpg" ContentType="image/jpeg"/><Default Extension="jpeg" ContentType="image/jpeg"/><Default Extension="png" ContentType="image/png"/><Default Extension="webp" ContentType="image/webp"/>${media.length ? '<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>' : ''}<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`],
    ['_rels/.rels', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ['xl/workbook.xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Registrations" sheetId="1" r:id="rId1"/></sheets></workbook>`],
    ['xl/_rels/workbook.xml.rels', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs></styleSheet>`],
    ['xl/worksheets/sheet1.xml', sheet],
    ...(media.length ? [
      ['xl/worksheets/_rels/sheet1.xml.rels', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/>${photos.map((ph, i) => ph ? `<Relationship Id="rId${100 + i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://aurangabadyouthpower.dpdns.org/api/runner-photo?id=${ph.id}" TargetMode="External"/>` : '').join('')}</Relationships>`],
      ['xl/drawings/drawing1.xml', drawing],
      ['xl/drawings/_rels/drawing1.xml.rels', drawingRels],
      ...media,
    ] : []),
  ]);
}
function registrationRows() {
  const head = ['Application Number', 'Name', 'Father Name', 'Age', 'Gender', 'Mobile', 'Aadhaar',
    'Address', 'Fit', 'Rules', 'UTR', 'Photo', 'Status', 'Date'];
  const rows = db.registrations.map(r =>
    [r.id, r.name, r.fatherName, r.age, r.gender, r.mobile, r.aadhaar, r.address,
     r.fit, 'Yes', r.utr, r.runnerPhoto ? 'Yes' : 'No', r.status, r.createdAt]);
  return { head, rows };
}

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
    return 'Payment QR must be a photo (JPG/PNG).';
  const buf = Buffer.from(String(q.dataBase64), 'base64');
  if (!buf.length || buf.length > 10 * 1024 * 1024)
    return 'Payment QR image must be smaller than 10 MB.';
  const ext = type.split('/')[1].replace('jpeg', 'jpg');
  const fileName = 'payment-qr.' + ext;
  fs.writeFileSync(path.join(DATA_DIR, fileName), buf);
  db.settings.qrFile = { fileName, type };
  return '';
}
function openCheck(settings) {
  if (!settings.open) return '';
  if (!UPI_RE.test(settings.upiId))
    return 'Please enter a correct UPI ID before opening registration (example: name@okhdfcbank).';
  if (!settings.qrFile)
    return 'Please upload your Payment QR code before opening registration (compulsory).';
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

function verifyToken(r) {
  const secret = (db.organizer && db.organizer.hash) || 'running-competition';
  return crypto.createHash('sha256').update(r.id + '|' + r.mobile + '|' + r.utr + '|' + secret).digest('hex').slice(0, 16);
}
function slipHtml(r, opts = {}) {
  const s = db.settings;
  const statusText = r.status === 'verified' ? 'Approved ✓'
    : r.status === 'rejected' ? 'Rejected — please contact the organizer'
    : 'Pending Verification';
  const statusColor = r.status === 'verified' ? '#15803d'
    : r.status === 'rejected' ? '#b91c1c' : '#b45309';
  const rows = [
    ['Application Number', r.id], ['Name', r.name], ['Father Name', r.fatherName],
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
  const photoImg = r.runnerPhoto
    ? `<p style="text-align:center"><img src="/api/runner-photo?id=${r.id}&phone=${esc(r.mobile)}" alt="Runner Photo" style="width:150px;height:180px;object-fit:cover;border:2px solid #111;border-radius:8px"></p>` : '';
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
@media print{.btns,.hint{display:none}body{background:#fff}.wrap{max-width:none;padding:0}.card{border:1.5px solid #000;box-shadow:none;page-break-inside:avoid}table{font-size:13px}td{padding:5px 8px}.bib{font-size:26px}h1{font-size:20px}}
@page{size:A4;margin:10mm}
</style></head><body><div class="wrap">
<div class="card" id="card">
<h1>${esc(s.competitionName)}</h1>
<p class="sub">${esc(s.date)}${s.date && s.venue ? ' • ' : ''}${esc(s.venue)}</p>
<p class="sub">${opts.full ? 'Registration Form' : 'Registration Slip'}</p>
<div class="bib">${esc(r.id)}</div>
${photoImg}
<div class="status">${esc(statusText)}</div>
<table>${rows}</table>
${aadhaarImg}
${payImg}
<div style="text-align:center;margin:16px 0"><canvas id="verifyQr" width="230" height="230" style="border:2px solid #111;border-radius:10px"></canvas><p class="hint"><b>Organizer Scan to Verify</b><br>${esc(r.id)} • ${esc(statusText)}</p></div>
<div class="sig"><span>Runner Sign: ______</span><span>Organizer Sign: ______</span></div>
<p style="text-align:center;color:#6b7280;font-size:13px;margin:18px 0 0">Made By <b>Sayeed Studio</b></p>
</div>
<div class="btns">
<button class="grey" onclick="window.print()">Print / Save PDF</button>
<a class="btn blue" href="/">Home</a>
</div>
<p class="hint"><b>Please note your Application Number. After final approval, please download your slip one more time.</b></p><p class="hint">If opened inside WhatsApp, first tap ⋮ → Open in Chrome.</p>
</div>
<script src="/qrcode.js"></script>
<script>
try{drawQr(document.getElementById('verifyQr'),location.origin+'/v/${r.id}?t=${verifyToken(r)}',230);}catch(e){}
var LINES=${JSON.stringify([
    s.competitionName, [s.date, s.venue].filter(Boolean).join(' • '),
    (opts.full ? 'Registration Form ' : 'Registration Slip ') + r.id, statusText,
    'Name: ' + r.name, 'Father: ' + r.fatherName, 'Age/Gender: ' + r.age + ' / ' + r.gender,
    'Mobile: ' + r.mobile, 'Aadhaar: ' + (opts.full ? r.aadhaar : maskAadhaar(r.aadhaar)),
    'Address: ' + r.address, 'Category: ' + r.category, 'Fit: ' + r.fit,
    'Fee: Rs.' + r.fee, 'UTR: ' + r.utr, 'Rules: Obey all rules OK',
  ])};
var PHOTO_URL=${JSON.stringify(r.runnerPhoto ? `/api/runner-photo?id=${r.id}&phone=${r.mobile}` : '')};
function makeCanvas(cb){
  var c=document.createElement('canvas');c.width=900;
  var photoH=PHOTO_URL?300:0;
  c.height=120+photoH+LINES.length*52;
  var x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);
  x.strokeStyle='#111';x.lineWidth=6;x.strokeRect(8,8,c.width-16,c.height-16);
  x.fillStyle='#111';x.textAlign='center';
  LINES.forEach(function(t,i){
    x.font=(i<4?'bold ':'')+(i===2?40:30)+'px Arial';
    x.fillText(t,c.width/2,80+(i<4?0:photoH)+i*52,c.width-60);
  });
  if(!PHOTO_URL) return cb(c);
  var img=new Image();
  img.onload=function(){
    var w=240,h=280,dx=(c.width-w)/2,dy=250;
    var scale=Math.max(w/img.width,h/img.height);
    var sw=w/scale,sh=h/scale,sx=(img.width-sw)/2,sy=(img.height-sh)/2;
    x.drawImage(img,sx,sy,sw,sh,dx,dy,w,h);
    x.strokeRect(dx,dy,w,h);
    cb(c);
  };
  img.onerror=function(){cb(c);};
  img.src=PHOTO_URL;
}
function downloadPng(){
  makeCanvas(function(c){c.toBlob(function(b){
    var a=document.createElement('a');
    a.href=URL.createObjectURL(b);a.download='${esc(r.id)}-${opts.full ? 'form' : 'slip'}.png';
    document.body.appendChild(a);a.click();a.remove();
    setTimeout(function(){URL.revokeObjectURL(a.href)},4000);
  },'image/png');});
}
function sharePng(){
  makeCanvas(function(c){c.toBlob(function(b){
    var f=new File([b],'${esc(r.id)}-${opts.full ? 'form' : 'slip'}.png',{type:'image/png'});
    if(navigator.canShare&&navigator.canShare({files:[f]})){
      navigator.share({files:[f],title:'${esc(r.id)}'}).catch(function(){});
    }else{downloadPng();}
  },'image/png');});
}
</script></body></html>`;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;

    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      return send(res, 200, fs.readFileSync(path.join(ROOT, 'public', 'index.html')), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/qrcode.js') {
      return send(res, 200, fs.readFileSync(path.join(ROOT, 'public', 'qrcode.js')), 'text/javascript; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/payment-qr') {
      const q = db.settings.qrFile;
      if (!q) return sendJson(res, 404, { error: 'QR has not been uploaded.' });
      const fp = path.join(DATA_DIR, path.basename(q.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'QR not found.' });
      return send(res, 200, fs.readFileSync(fp), q.type);
    }
    if (req.method === 'GET' && p === '/api/state') {
      return sendJson(res, 200, { settings: publicSettings(), loggedIn: isAuthed(req), settingsLoggedIn: isSettingsAuthed(req), settingsPasswordSet: !!db.settingsAuth });
    }

    if (req.method === 'POST' && p === '/api/setup') {
      if (db.organizer) return sendJson(res, 400, { error: 'Organizer password already set. Please login.' });
      const b = await readBody(req);
      if (!b.password || String(b.password).length < 4)
        return sendJson(res, 400, { error: 'Password must be at least 4 characters.' });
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
        return sendJson(res, 401, { error: 'Wrong password.' });
      sessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/logout') {
      const m = (req.headers.cookie || '').match(/session=([a-f0-9]+)/);
      if (m) sessions.delete(m[1]);
      const sm = (req.headers.cookie || '').match(/ssession=([a-f0-9]+)/);
      if (sm) settingsSessions.delete(sm[1]);
      res.setHeader('Set-Cookie', ['session=; HttpOnly; Path=/; Max-Age=0', 'ssession=; HttpOnly; Path=/; Max-Age=0']);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/change-password') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const b = await readBody(req);
      if (!checkPassword(b.oldPassword || ''))
        return sendJson(res, 401, { error: 'Old password is wrong.' });
      if (!b.newPassword || String(b.newPassword).length < 4)
        return sendJson(res, 400, { error: 'New password must be at least 4 characters.' });
      const salt = crypto.randomBytes(16).toString('hex');
      db.organizer = { salt, hash: hashPassword(b.newPassword, salt) };
      save();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/settings-login') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const b = await readBody(req);
      const username = String(b.username || '').trim();
      if (!username) return sendJson(res, 400, { error: 'Settings username is compulsory.' });
      if (!db.settingsAuth) {
        if (!b.password || String(b.password).length < 4)
          return sendJson(res, 400, { error: 'Settings password must be at least 4 characters.' });
        const salt = crypto.randomBytes(16).toString('hex');
        db.settingsAuth = { username, salt, hash: hashPassword(b.password, salt) }; save();
      } else {
        if (!db.settingsAuth.username) { db.settingsAuth.username = username; save(); }
        if (db.settingsAuth.username.toLowerCase() !== username.toLowerCase() || !checkSettingsPassword(b.password || ''))
          return sendJson(res, 401, { error: 'Wrong settings username or password.' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      settingsSessions.set(token, Date.now() + 12 * 3600 * 1000);
      res.setHeader('Set-Cookie', `ssession=${token}; HttpOnly; Path=/; Max-Age=${12 * 3600}; SameSite=Lax`);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/settings-reset') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const b = await readBody(req);
      if (!checkPassword(b.password || ''))
        return sendJson(res, 401, { error: 'Organizer password is wrong.' });
      const username = String(b.username || '').trim();
      if (!username) return sendJson(res, 400, { error: 'Settings username is compulsory for reset.' });
      if (db.settingsAuth && db.settingsAuth.username &&
          db.settingsAuth.username.toLowerCase() !== username.toLowerCase())
        return sendJson(res, 401, { error: 'Settings username does not match.' });
      delete db.settingsAuth; settingsSessions.clear(); save();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && p === '/api/settings') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      if (!isSettingsAuthed(req)) return sendJson(res, 401, { error: 'Please login to Competition Settings portal first.' });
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
      if (!s.open) return sendJson(res, 400, { error: 'Registration is currently closed.' });
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const fatherName = String(b.fatherName || '').trim();
      const mobile = String(b.mobile || '').replace(/\D/g, '').slice(-10);
      const aadhaar = String(b.aadhaar || '').replace(/\D/g, '');
      const address = String(b.address || '').trim();
      const age = Number(b.age);
      const gender = ['Male', 'Female', 'Other'].includes(b.gender) ? b.gender : '';
      const category = s.categories.includes(b.category) ? b.category : '';
      const utr = String(b.utr || '').replace(/[\s-]/g, '').toUpperCase();
      if (!name) return sendJson(res, 400, { error: 'Please enter your name.' });
      if (!fatherName) return sendJson(res, 400, { error: 'Please enter father name.' });
      if (!Number.isInteger(age) || age < 5 || age > 100)
        return sendJson(res, 400, { error: 'Please enter a correct age.' });
      if (!gender) return sendJson(res, 400, { error: 'Please select gender.' });
      if (mobile.length !== 10) return sendJson(res, 400, { error: 'Please enter a correct 10-digit mobile number.' });
      if (aadhaar.length !== 12) return sendJson(res, 400, { error: 'Aadhaar number must be 12 digits.' });
      if (!address) return sendJson(res, 400, { error: 'Please enter address.' });
      if (!category) return sendJson(res, 400, { error: 'Please select category.' });
      if (b.fit !== 'Fit') return sendJson(res, 400, { error: 'Only Fit runners can register.' });
      if (b.rules !== true) return sendJson(res, 400, { error: 'Please tick "I will obey all competition rules".' });
      if (!utr || utr.length < 6) return sendJson(res, 400, { error: 'Payment Transaction ID (UTR) is compulsory.' });
      const pf = b.paymentScreenshot;
      let payBuf = null, payType = '';
      if (pf && pf.dataBase64) {
        payType = String(pf.type || '');
        if (!/^image\/(jpeg|png|webp)$/.test(payType))
          return sendJson(res, 400, { error: 'Payment screenshot must be a photo (JPG/PNG).' });
        payBuf = Buffer.from(String(pf.dataBase64), 'base64');
        if (!payBuf.length || payBuf.length > 10 * 1024 * 1024)
          return sendJson(res, 400, { error: 'Payment screenshot must be smaller than 10 MB.' });
      }
      if (!payBuf)
        return sendJson(res, 400, { error: 'Payment screenshot upload is compulsory.' });
      const rp = b.runnerPhoto;
      if (!rp || !rp.dataBase64) return sendJson(res, 400, { error: 'Please upload runner photo.' });
      const photoType = String(rp.type || '');
      if (!/^image\/(jpeg|png|webp)$/.test(photoType))
        return sendJson(res, 400, { error: 'Runner photo must be JPG/PNG.' });
      const photoBuf = Buffer.from(String(rp.dataBase64), 'base64');
      if (!photoBuf.length || photoBuf.length > 10 * 1024 * 1024)
        return sendJson(res, 400, { error: 'Runner photo must be smaller than 10 MB.' });
      const f = b.aadhaarFile;
      if (!f || !f.dataBase64) return sendJson(res, 400, { error: 'Please upload Aadhaar card photo/PDF.' });
      const type = String(f.type || '');
      if (!/^(image\/(jpeg|png|webp)|application\/pdf)$/.test(type))
        return sendJson(res, 400, { error: 'Aadhaar file must be a photo (JPG/PNG) or PDF.' });
      const buf = Buffer.from(String(f.dataBase64), 'base64');
      if (!buf.length || buf.length > 10 * 1024 * 1024)
        return sendJson(res, 400, { error: 'Aadhaar file must be smaller than 10 MB.' });
      if (utr && db.registrations.some(r => r.utr && String(r.utr).replace(/[\s-]/g, '').toUpperCase() === utr))
        return sendJson(res, 400, { error: 'This Transaction ID has already been used.' });
      if (db.registrations.some(r => r.aadhaar === aadhaar))
        return sendJson(res, 400, { error: 'Registration with this Aadhaar has already been done.' });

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
      const photoName = id + '-photo.' + photoType.split('/')[1].replace('jpeg', 'jpg');
      fs.writeFileSync(path.join(UPLOAD_DIR, photoName), photoBuf);
      const reg = {
        id, name, fatherName, age, gender, mobile, aadhaar, address, category,
        fit: 'Fit', rules: true, fee: s.fee, utr, status: 'pending',
        aadhaarFile: { fileName, type, originalName: String(f.name || fileName).slice(0, 100) },
        paymentScreenshot,
        runnerPhoto: { fileName: photoName, type: photoType },
        createdAt: new Date().toISOString(),
      };
      db.registrations.push(reg); save();
      return sendJson(res, 200, { ok: true, slip: slipData(reg), slipUrl: `/slip/${id}?phone=${mobile}` });
    }

    if (req.method === 'GET' && p === '/api/slip') {
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || r.mobile !== String(url.searchParams.get('phone') || '').replace(/\D/g, '').slice(-10))
        return sendJson(res, 404, { error: 'Registration not found. Please check ID and mobile.' });
      return sendJson(res, 200, { slip: slipData(r), slipUrl: `/slip/${r.id}?phone=${r.mobile}` });
    }
    const verifyMatch = p.match(/^\/(?:verify|v)\/(RC-\d+)$/);
    if (req.method === 'GET' && verifyMatch) {
      const r = db.registrations.find(x => x.id === verifyMatch[1]);
      const ok = r && url.searchParams.get('t') === verifyToken(r);
      const statusText = !ok ? '❌ FAKE / NOT FOUND'
        : r.status === 'verified' ? '✅ REAL — APPROVED'
        : r.status === 'rejected' ? '⚠ REAL — REJECTED' : '⏳ REAL — PENDING VERIFICATION';
      const color = !ok ? '#b91c1c' : r.status === 'verified' ? '#15803d' : '#b45309';
      return send(res, 200, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Verify Slip</title><style>body{font-family:system-ui,Arial,sans-serif;margin:0;background:#f0fdf4}.wrap{max-width:520px;margin:0 auto;padding:18px}.card{background:#fff;border-radius:20px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.15);text-align:center}h1{font-size:24px}.st{font-size:24px;font-weight:900;color:${color};border:3px solid ${color};border-radius:14px;padding:14px;margin:16px 0}img{width:140px;height:168px;object-fit:cover;border:2px solid #111;border-radius:10px}a{display:block;background:#15803d;color:#fff;padding:15px;border-radius:14px;text-decoration:none;font-weight:800;margin-top:16px}</style></head><body><div class="wrap"><div class="card"><h1>${esc(db.settings.competitionName)}</h1><div class="st">${statusText}</div>${ok ? `${r.runnerPhoto ? `<img src="/api/runner-photo?id=${r.id}&phone=${esc(r.mobile)}">` : ''}<p><b>Application Number:</b> ${esc(r.id)}<br><b>Name:</b> ${esc(r.name)}<br><b>Mobile:</b> ${esc(r.mobile)}<br><b>Category:</b> ${esc(r.category)}</p>` : '<p>This slip is not in our system. Do not allow entry.</p>'}<a href="/#organizer" onclick="try{sessionStorage.setItem('keepLogin','1')}catch(e){}">⬅ Back to Scanner</a><a href="/" style="background:#374151">Home</a></div></div></body></html>`, 'text/html; charset=utf-8');
    }
    const slipMatch = p.match(/^\/slip\/(RC-\d+)$/);
    if (req.method === 'GET' && slipMatch) {
      const r = db.registrations.find(x => x.id === slipMatch[1]);
      if (!r || r.mobile !== String(url.searchParams.get('phone') || '').replace(/\D/g, '').slice(-10))
        return send(res, 404, '<h2>Slip not found. Please check registration ID and mobile.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      return send(res, 200, slipHtml(r), 'text/html; charset=utf-8');
    }

    // ---- Organizer only ----
    const formMatch = p.match(/^\/form\/(RC-\d+)$/);
    if (req.method === 'GET' && formMatch) {
      if (!isAuthed(req)) return send(res, 401, '<h2>Please login as organizer first.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      const r = db.registrations.find(x => x.id === formMatch[1]);
      if (!r) return send(res, 404, '<h2>Registration not found.</h2>', 'text/html; charset=utf-8');
      return send(res, 200, slipHtml(r, { full: true }), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/forms/all') {
      if (!isAuthed(req)) return send(res, 401, '<h2>Please login as organizer first.</h2><a href="/">Home</a>', 'text/html; charset=utf-8');
      const pages = db.registrations.map(r =>
        slipHtml(r, { full: true }).replace(/<div class="btns">[\s\S]*?<\/div>/, '')
      ).join('<div style="page-break-after:always"></div>');
      return send(res, 200, pages || '<h2>No registrations yet.</h2>', 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/registrations') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      return sendJson(res, 200, { registrations: db.registrations, settings: publicSettings() });
    }
    if (req.method === 'GET' && p === '/api/runner-photo') {
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      const phoneOk = r && r.mobile === String(url.searchParams.get('phone') || '').replace(/\D/g, '').slice(-10);
      if (!isAuthed(req) && !phoneOk) return sendJson(res, 401, { error: 'Please login first.' });
      if (!r || !r.runnerPhoto) return sendJson(res, 404, { error: 'Photo not found.' });
      const fp = path.join(UPLOAD_DIR, path.basename(r.runnerPhoto.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'Photo not found.' });
      res.setHeader('Content-Disposition', `inline; filename="${r.runnerPhoto.fileName}"`);
      return send(res, 200, fs.readFileSync(fp), r.runnerPhoto.type);
    }
    if (req.method === 'GET' && p === '/api/aadhaar-file') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || !r.aadhaarFile) return sendJson(res, 404, { error: 'File not found.' });
      const fp = path.join(UPLOAD_DIR, path.basename(r.aadhaarFile.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'File not found.' });
      res.setHeader('Content-Disposition', `inline; filename="${r.aadhaarFile.fileName}"`);
      return send(res, 200, fs.readFileSync(fp), r.aadhaarFile.type);
    }
    if (req.method === 'GET' && p === '/api/payment-file') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const r = db.registrations.find(x => x.id === url.searchParams.get('id'));
      if (!r || !r.paymentScreenshot) return sendJson(res, 404, { error: 'Screenshot not found.' });
      const fp = path.join(UPLOAD_DIR, path.basename(r.paymentScreenshot.fileName));
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: 'Screenshot not found.' });
      res.setHeader('Content-Disposition', `inline; filename="${r.paymentScreenshot.fileName}"`);
      return send(res, 200, fs.readFileSync(fp), r.paymentScreenshot.type);
    }
    if (req.method === 'GET' && p === '/api/csv') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const { head, rows } = registrationRows();
      const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
      const lines = [head.map(q).join(',')].concat(rows.map(row => row.map(q).join(',')));
      res.setHeader('Content-Disposition', 'attachment; filename="registrations.csv"');
      return send(res, 200, '﻿' + lines.join('\r\n'), 'text/csv; charset=utf-8');
    }
    if (req.method === 'GET' && p === '/api/excel') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const { head, rows } = registrationRows();
      const photos = db.registrations.map(r => {
        if (!r.runnerPhoto) return null;
        const fp = path.join(UPLOAD_DIR, path.basename(r.runnerPhoto.fileName));
        if (!fs.existsSync(fp)) return null;
        const ext = (path.extname(fp).slice(1) || 'jpg').toLowerCase();
        return { buf: fs.readFileSync(fp), ext: ext === 'jpeg' ? 'jpg' : ext, id: r.id };
      });
      res.setHeader('Content-Disposition', 'attachment; filename="registrations.xlsx"');
      return send(res, 200, buildXlsx(head, rows, photos),
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    }
    if (req.method === 'POST' && p === '/api/verify') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const b = await readBody(req);
      const r = db.registrations.find(x => x.id === b.id);
      if (!r) return sendJson(res, 404, { error: 'Registration not found.' });
      if (!['verified', 'rejected', 'pending'].includes(b.status))
        return sendJson(res, 400, { error: 'Invalid status.' });
      if (r.status === 'verified' && b.status === 'pending')
        return sendJson(res, 400, { error: 'Approved registration cannot be made pending. Only reject is allowed.' });
      r.status = b.status; save();
      return sendJson(res, 200, { ok: true, id: r.id, status: r.status });
    }
    if (req.method === 'POST' && p === '/api/delete') {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Please login first.' });
      const b = await readBody(req);
      const i = db.registrations.findIndex(x => x.id === b.id);
      if (i < 0) return sendJson(res, 404, { error: 'Registration not found.' });
      const [r] = db.registrations.splice(i, 1);
      if (r.aadhaarFile) {
        try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(r.aadhaarFile.fileName))); } catch {}
      }
      if (r.paymentScreenshot) {
        try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(r.paymentScreenshot.fileName))); } catch {}
      }
      if (r.runnerPhoto) {
        try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(r.runnerPhoto.fileName))); } catch {}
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

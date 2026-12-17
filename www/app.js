const ExifEngine = (() => {
  const EXIF_HEADER = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00];

  function emptyMeta() {
    return {
      make: '', model: '', dateTimeOriginal: '', orientation: '1',
      artist: '', software: '', copyright: '', description: '',
      gpsLat: '', gpsLon: '', gpsAlt: ''
    };
  }

  function readAscii(view, offset, count) {
    let s = '';
    for (let i = 0; i < count && offset + i < view.byteLength; i++) {
      const c = view.getUint8(offset + i);
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s.trim();
  }

  function readRat(view, off, le) {
    const n = view.getUint32(off, le);
    const d = view.getUint32(off + 4, le);
    return d === 0 ? 0 : n / d;
  }

  function dmsToDec(d, m, s, ref) {
    let v = d + m / 60 + s / 3600;
    if (ref === 'S' || ref === 'W') v = -v;
    return Number(v.toFixed(6));
  }

  function decToDms(val) {
    const abs = Math.abs(val);
    let deg = Math.floor(abs);
    const mf = (abs - deg) * 60;
    let min = Math.floor(mf);
    let sec = Math.round((mf - min) * 60 * 1000);
    if (sec >= 60000) { sec = 0; min++; }
    if (min >= 60) { min = 0; deg++; }
    return [[deg, 1], [min, 1], [sec, 1000]];
  }

  function isNum(s) {
    return s !== '' && !Number.isNaN(Number(s)) && Number.isFinite(Number(s));
  }

  function findExif(bytes) {
    if (bytes.length < 4 || bytes[0] !== 0xFF || bytes[1] !== 0xD8) return null;
    let o = 2;
    while (o + 4 <= bytes.length) {
      if (bytes[o] !== 0xFF) break;
      const m = bytes[o + 1];
      if (m === 0xDA || m === 0xD9) break;
      const len = (bytes[o + 2] << 8) | bytes[o + 3];
      if (len < 2 || o + 2 + len > bytes.length) break;
      if (m === 0xE1 && len >= 16 &&
          bytes[o + 4] === 0x45 && bytes[o + 5] === 0x78 && bytes[o + 6] === 0x69 &&
          bytes[o + 7] === 0x66 && bytes[o + 8] === 0 && bytes[o + 9] === 0) {
        return { start: o, totalLength: len + 2, tiffStart: o + 10 };
      }
      o += 2 + len;
    }
    return null;
  }

  function read(buf) {
    const bytes = new Uint8Array(buf);
    const meta = emptyMeta();
    const seg = findExif(bytes);
    if (!seg) return { meta, hasExif: false };
    const view = new DataView(buf, seg.tiffStart, seg.totalLength - 10);
    if (view.byteLength < 8) return { meta, hasExif: false };
    const endian = view.getUint16(0, false);
    if (endian !== 0x4949 && endian !== 0x4D4D) return { meta, hasExif: false };
    const le = endian === 0x4949;
    const firstIfd = view.getUint32(4, le);

    function parse(ifdOff, cb) {
      if (ifdOff + 2 > view.byteLength) return;
      const cnt = view.getUint16(ifdOff, le);
      for (let i = 0; i < cnt; i++) {
        const e = ifdOff + 2 + i * 12;
        if (e + 12 > view.byteLength) break;
        const tag = view.getUint16(e, le);
        const type = view.getUint16(e + 2, le);
        const num = view.getUint32(e + 4, le);
        const sz = num * (type === 1 || type === 2 ? 1 : type === 3 ? 2 : type === 4 ? 4 : 8);
        const vo = sz <= 4 ? e + 8 : view.getUint32(e + 8, le);
        if (vo < view.byteLength) cb(tag, type, num, vo);
      }
    }

    let exifOff = 0, gpsOff = 0;
    parse(firstIfd, (t, ty, n, v) => {
      if (t === 0x010E) meta.description = readAscii(view, v, n);
      else if (t === 0x010F) meta.make = readAscii(view, v, n);
      else if (t === 0x0110) meta.model = readAscii(view, v, n);
      else if (t === 0x0112) meta.orientation = String(view.getUint16(v, le));
      else if (t === 0x0131) meta.software = readAscii(view, v, n);
      else if (t === 0x013B) meta.artist = readAscii(view, v, n);
      else if (t === 0x8298) meta.copyright = readAscii(view, v, n);
      else if (t === 0x8769) exifOff = view.getUint32(v, le);
      else if (t === 0x8825) gpsOff = view.getUint32(v, le);
    });

    if (exifOff) {
      parse(exifOff, (t, ty, n, v) => {
        if (t === 0x9003) meta.dateTimeOriginal = readAscii(view, v, n);
      });
    }

    if (gpsOff) {
      let latR = 'N', lonR = 'E', altR = 0, latD = null, lonD = null, altV = null;
      parse(gpsOff, (t, ty, n, v) => {
        if (t === 0x0001) latR = readAscii(view, v, n) || 'N';
        else if (t === 0x0002 && n === 3 && v + 24 <= view.byteLength) latD = [readRat(view, v, le), readRat(view, v + 8, le), readRat(view, v + 16, le)];
        else if (t === 0x0003) lonR = readAscii(view, v, n) || 'E';
        else if (t === 0x0004 && n === 3 && v + 24 <= view.byteLength) lonD = [readRat(view, v, le), readRat(view, v + 8, le), readRat(view, v + 16, le)];
        else if (t === 0x0005) altR = view.getUint8(v);
        else if (t === 0x0006 && n === 1 && v + 8 <= view.byteLength) altV = readRat(view, v, le);
      });
      if (latD) meta.gpsLat = String(dmsToDec(latD[0], latD[1], latD[2], latR));
      if (lonD) meta.gpsLon = String(dmsToDec(lonD[0], lonD[1], lonD[2], lonR));
      if (altV !== null) meta.gpsAlt = String(Number((altR === 1 ? -altV : altV).toFixed(2)));
    }
    return { meta, hasExif: true };
  }

  function strBytes(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) out.push(str.charCodeAt(i) < 128 ? str.charCodeAt(i) : 0x3F);
    out.push(0);
    if (out.length % 2 === 1 && out.length > 4) out.push(0);
    return out;
  }

  function u16(a, v) { a.push((v >> 8) & 0xFF, v & 0xFF); }
  function u32(a, v) { a.push((v >>> 24) & 0xFF, (v >>> 16) & 0xFF, (v >>> 8) & 0xFF, v & 0xFF); }

  function buildApp1(meta) {
    const latS = String(meta.gpsLat || '').trim();
    const lonS = String(meta.gpsLon || '').trim();
    const altS = String(meta.gpsAlt || '').trim();
    const hasGps = isNum(latS) && isNum(lonS) && Math.abs(Number(latS)) <= 90 && Math.abs(Number(lonS)) <= 180;
    const hasSub = Boolean(String(meta.dateTimeOriginal || '').trim());
    const hasBasic = Boolean(meta.description || meta.make || meta.model || meta.software || meta.artist || meta.copyright || (meta.orientation && meta.orientation !== '1'));
    if (!hasBasic && !hasSub && !hasGps) return null;

    const ifd0 = [];
    if (meta.description) ifd0.push({ tag: 0x010E, type: 2, data: strBytes(meta.description) });
    if (meta.make) ifd0.push({ tag: 0x010F, type: 2, data: strBytes(meta.make) });
    if (meta.model) ifd0.push({ tag: 0x0110, type: 2, data: strBytes(meta.model) });
    ifd0.push({ tag: 0x0112, type: 3, u16: parseInt(meta.orientation || '1', 10) || 1 });
    if (meta.software) ifd0.push({ tag: 0x0131, type: 2, data: strBytes(meta.software) });
    if (meta.artist) ifd0.push({ tag: 0x013B, type: 2, data: strBytes(meta.artist) });
    if (meta.copyright) ifd0.push({ tag: 0x8298, type: 2, data: strBytes(meta.copyright) });

    const exifIfd = hasSub ? [{ tag: 0x9003, type: 2, data: strBytes(meta.dateTimeOriginal.trim()) }] : [];
    const gpsIfd = [];
    if (hasGps) {
      const lat = Number(latS), lon = Number(lonS);
      gpsIfd.push({ tag: 0x0001, type: 2, data: strBytes(lat >= 0 ? 'N' : 'S') });
      gpsIfd.push({ tag: 0x0002, type: 5, rats: decToDms(lat) });
      gpsIfd.push({ tag: 0x0003, type: 2, data: strBytes(lon >= 0 ? 'E' : 'W') });
      gpsIfd.push({ tag: 0x0004, type: 5, rats: decToDms(lon) });
      if (isNum(altS)) {
        const alt = Number(altS);
        gpsIfd.push({ tag: 0x0005, type: 1, u8: alt < 0 ? 1 : 0 });
        gpsIfd.push({ tag: 0x0006, type: 5, rats: [[Math.round(Math.abs(alt) * 100), 100]] });
      }
    }

    if (exifIfd.length) ifd0.push({ tag: 0x8769, type: 4, u32: 0 });
    if (gpsIfd.length) ifd0.push({ tag: 0x8825, type: 4, u32: 0 });
    ifd0.sort((a, b) => a.tag - b.tag);
    exifIfd.sort((a, b) => a.tag - b.tag);
    gpsIfd.sort((a, b) => a.tag - b.tag);

    function ser(entries, start) {
      let extraOff = start + 2 + entries.length * 12 + 4;
      const tb = [], eb = [];
      u16(tb, entries.length);
      for (const e of entries) {
        u16(tb, e.tag);
        u16(tb, e.type);
        if (e.type === 2) {
          u32(tb, e.data.length);
          if (e.data.length <= 4) { for (let i = 0; i < 4; i++) tb.push(e.data[i] ?? 0); }
          else { u32(tb, extraOff); eb.push(...e.data); extraOff += e.data.length; }
        } else if (e.type === 3) { u32(tb, 1); u16(tb, e.u16); tb.push(0, 0); }
        else if (e.type === 1) { u32(tb, 1); tb.push(e.u8, 0, 0, 0); }
        else if (e.type === 4) { u32(tb, 1); u32(tb, e.u32); }
        else if (e.type === 5) {
          u32(tb, e.rats.length);
          u32(tb, extraOff);
          for (const [n, d] of e.rats) { u32(eb, n); u32(eb, d); extraOff += 8; }
        }
      }
      u32(tb, 0);
      return { bytes: [...tb, ...eb], next: extraOff };
    }

    const tiff = [0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08];
    let cur = ser(ifd0, 8).next;
    let eb = [], gb = [];
    if (exifIfd.length) { ifd0.find(e => e.tag === 0x8769).u32 = cur; const r = ser(exifIfd, cur); eb = r.bytes; cur = r.next; }
    if (gpsIfd.length) { ifd0.find(e => e.tag === 0x8825).u32 = cur; const r = ser(gpsIfd, cur); gb = r.bytes; cur = r.next; }
    tiff.push(...ser(ifd0, 8).bytes, ...eb, ...gb);
    const len = 2 + EXIF_HEADER.length + tiff.length;
    if (len > 0xFFFF) throw new Error('Metadata exceeds 64 KB JPEG limit.');
    return new Uint8Array([0xFF, 0xE1, (len >> 8) & 0xFF, len & 0xFF, ...EXIF_HEADER, ...tiff]);
  }

  function write(buf, meta, stripExtra = false) {
    const bytes = new Uint8Array(buf);
    if (bytes.length < 2 || bytes[0] !== 0xFF || bytes[1] !== 0xD8) throw new Error('Not a valid JPEG.');
    const chunks = [bytes.subarray(0, 2)];
    let o = 2;
    while (o + 4 <= bytes.length && bytes[o] === 0xFF) {
      const m = bytes[o + 1];
      if (m === 0xDA || m === 0xD9) break;
      const len = (bytes[o + 2] << 8) | bytes[o + 3];
      if (len < 2 || o + 2 + len > bytes.length) break;
      const isExif = m === 0xE1 && len >= 8 && bytes[o + 4] === 0x45 && bytes[o + 5] === 0x78 && bytes[o + 6] === 0x69 && bytes[o + 7] === 0x66 && bytes[o + 8] === 0 && bytes[o + 9] === 0;
      const isExtra = stripExtra && (m === 0xE1 || m === 0xED || m === 0xEE || m === 0xFE);
      if (!isExif && !isExtra) chunks.push(bytes.subarray(o, o + 2 + len));
      o += 2 + len;
    }
    chunks.push(bytes.subarray(o));
    const app1 = buildApp1(meta);
    const all = app1 ? [chunks[0], app1, ...chunks.slice(1)] : chunks;
    const out = new Uint8Array(all.reduce((s, c) => s + c.length, 0));
    let p = 0;
    for (const c of all) { out.set(c, p); p += c.length; }
    return new Blob([out], { type: 'image/jpeg' });
  }

  return { emptyMeta, read, write };
})();

const FIELDS = [
  { key: 'make', label: 'Camera Make', placeholder: 'e.g., Pixel, Apple, Sony' },
  { key: 'model', label: 'Camera Model', placeholder: 'e.g., Pixel 9 Pro, A7 IV' },
  { key: 'dateTimeOriginal', label: 'Date / Time Taken', placeholder: 'YYYY:MM:DD HH:MM:SS' },
  { key: 'orientation', label: 'Orientation', type: 'select', options: [
    ['1', '1 — Normal (0°)'], ['2', '2 — Flip Horizontal'], ['3', '3 — Rotate 180°'],
    ['4', '4 — Flip Vertical'], ['5', '5 — Transpose'], ['6', '6 — Rotate 90° CW'],
    ['7', '7 — Transverse'], ['8', '8 — Rotate 270° CW']
  ]},
  { key: 'artist', label: 'Artist / Author', placeholder: 'Photographer name' },
  { key: 'software', label: 'Software', placeholder: 'Camera or editor name' },
  { key: 'copyright', label: 'Copyright', placeholder: 'e.g., (c) 2026 Your Name' },
  { key: 'description', label: 'Description / Caption', placeholder: 'Write a caption...' },
  { key: 'gpsLat', label: 'GPS Latitude', placeholder: 'e.g., 17.6868' },
  { key: 'gpsLon', label: 'GPS Longitude', placeholder: 'e.g., 83.2185' },
  { key: 'gpsAlt', label: 'GPS Altitude (m)', placeholder: 'e.g., 14.5' }
];

const state = {
  fileName: '', fileSize: 0, buffer: null,
  orig: ExifEngine.emptyMeta(), curr: ExifEngine.emptyMeta(),
  editingKey: null, previewUrl: '', stripExtra: false
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

let toastT = null;
function toast(msg) {
  $('toast').textContent = msg;
  $('toast').classList.add('show');
  clearTimeout(toastT);
  toastT = setTimeout(() => $('toast').classList.remove('show'), 2200);
}

function fmtBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(2) + ' MB';
}

function renderList() {
  let modCount = 0;
  const list = $('metaList');
  list.innerHTML = '';

  FIELDS.forEach((f) => {
    const origVal = String(state.orig[f.key] ?? '').trim();
    const currVal = String(state.curr[f.key] ?? '').trim();
    const changed = origVal !== currVal;
    if (changed) modCount++;

    const row = document.createElement('div');
    row.className = 'meta-row' + (changed ? ' modified' : '');

    const top = document.createElement('div');
    top.className = 'meta-row-top';

    const left = document.createElement('div');
    left.className = 'meta-label-wrap';
    left.innerHTML = `
      <div class="meta-label">${esc(f.label)}${changed ? '<span class="mod-dot"></span>' : ''}</div>
      <div class="meta-value${currVal ? '' : ' empty'}">${currVal ? esc(currVal) : 'Not set'}</div>
      ${changed ? `<div class="prev-value mono">Previous: ${esc(origVal || '(empty)')}</div>` : ''}
    `;

    const actions = document.createElement('div');
    actions.className = 'row-actions';

    if (changed) {
      const rev = document.createElement('button');
      rev.type = 'button';
      rev.className = 'revert-btn';
      rev.textContent = 'Revert';
      rev.onclick = () => {
        state.curr[f.key] = state.orig[f.key] ?? '';
        state.editingKey = null;
        renderList();
        toast(`Reverted ${f.label}`);
      };
      actions.appendChild(rev);
    }

    const pencil = document.createElement('button');
    pencil.type = 'button';
    pencil.className = 'pencil-btn';
    pencil.setAttribute('aria-label', `Edit ${f.label}`);
    pencil.innerHTML = `<svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M15.232 5.232l3.536 3.536M9 11l6-6 3 3-6 6H9v-3z"/><path stroke-linecap="round" stroke-linejoin="round" d="M19 20H5"/></svg>`;
    pencil.onclick = () => {
      state.editingKey = state.editingKey === f.key ? null : f.key;
      renderList();
    };
    actions.appendChild(pencil);

    top.appendChild(left);
    top.appendChild(actions);
    row.appendChild(top);

    if (state.editingKey === f.key) {
      const box = document.createElement('div');
      box.className = 'edit-box';
      let input;
      if (f.type === 'select') {
        input = document.createElement('select');
        input.className = 'edit-input';
        f.options.forEach(([v, lbl]) => {
          const opt = document.createElement('option');
          opt.value = v;
          opt.textContent = lbl;
          if (v === String(state.curr[f.key] || '1')) opt.selected = true;
          input.appendChild(opt);
        });
      } else {
        input = document.createElement('input');
        input.type = 'text';
        input.className = 'edit-input';
        input.placeholder = f.placeholder || '';
        input.value = state.curr[f.key] ?? '';
      }
      const doneBtn = document.createElement('button');
      doneBtn.type = 'button';
      doneBtn.className = 'btn btn-primary btn-sm';
      doneBtn.textContent = 'Done';
      doneBtn.onclick = () => {
        state.curr[f.key] = input.value;
        state.stripExtra = false;
        state.editingKey = null;
        renderList();
      };
      box.appendChild(input);
      box.appendChild(doneBtn);
      row.appendChild(box);
      setTimeout(() => input.focus(), 20);
    }

    list.appendChild(row);
  });

  const hasGps = Boolean(state.curr.gpsLat && state.curr.gpsLon);
  $('gpsChip').textContent = hasGps ? 'GPS: Present' : 'GPS: Clean';
  $('gpsChip').className = 'chip' + (hasGps ? ' warn' : '');
  $('footerStatus').textContent = modCount === 0 ? 'No changes yet' : `${modCount} field${modCount === 1 ? '' : 's'} edited`;
}

function loadBuf(buf, name, size) {
  if (state.previewUrl) URL.revokeObjectURL(state.previewUrl);
  state.previewUrl = URL.createObjectURL(new Blob([buf], { type: 'image/jpeg' }));
  state.buffer = buf;
  state.fileName = name;
  state.fileSize = size;
  state.stripExtra = false;
  state.editingKey = null;
  const { meta, hasExif } = ExifEngine.read(buf);
  state.orig = { ...meta };
  state.curr = { ...meta };
  $('previewImg').src = state.previewUrl;
  $('fileName').textContent = name;
  $('fileMeta').textContent = `${fmtBytes(size)} • JPEG`;
  $('exifChip').textContent = hasExif ? 'EXIF: Found' : 'EXIF: None';
  renderList();
  $('homeSection').classList.add('hidden');
  $('editorSection').classList.remove('hidden');
  $('bottomBar').classList.remove('hidden');
}

function handleFile(file) {
  if (!file) return;
  if (!/jpe?g$/i.test(file.name) && file.type !== 'image/jpeg') {
    toast('Please choose a JPEG photo (.jpg / .jpeg)');
    return;
  }
  const r = new FileReader();
  r.onload = (e) => { loadBuf(e.target.result, file.name, file.size); toast('Photo loaded cleanly'); };
  r.onerror = () => toast('Could not read file');
  r.readAsArrayBuffer(file);
}

async function loadSample() {
  const c = document.createElement('canvas');
  c.width = 960;
  c.height = 640;
  const x = c.getContext('2d');
  const g = x.createLinearGradient(0, 0, 960, 640);
  g.addColorStop(0, '#0f172a');
  g.addColorStop(0.5, '#0e7490');
  g.addColorStop(1, '#34d399');
  x.fillStyle = g;
  x.fillRect(0, 0, 960, 640);
  x.fillStyle = 'rgba(255,255,255,0.9)';
  x.font = 'bold 34px sans-serif';
  x.fillText('MetaVault Sample', 40, 70);
  const b = await new Promise((res) => c.toBlob(res, 'image/jpeg', 0.92));
  const raw = await b.arrayBuffer();
  const tagged = ExifEngine.write(raw, {
    make: 'Google', model: 'Pixel 9 Pro', dateTimeOriginal: '2026:12:17 15:06:00',
    orientation: '1', artist: 'Open Source Creator', software: 'MetaVault',
    copyright: '(c) 2026 MetaVault', description: 'Sample photo',
    gpsLat: '17.686815', gpsLon: '83.218482', gpsAlt: '14.5'
  });
  const buf = await tagged.arrayBuffer();
  loadBuf(buf, 'sample-photo.jpg', buf.byteLength);
  toast('Sample loaded with EXIF & GPS');
}

$('themeToggle').onclick = () => document.documentElement.classList.toggle('dark');
$('browseBtn').onclick = (e) => { e.stopPropagation(); $('fileInput').click(); };
$('sampleBtn').onclick = (e) => { e.stopPropagation(); loadSample(); };
$('changeBtn').onclick = () => $('fileInput').click();
$('dropzone').onclick = () => $('fileInput').click();
$('fileInput').onchange = (e) => { handleFile(e.target.files[0]); e.target.value = ''; };

['dragenter', 'dragover'].forEach((ev) => $('dropzone').addEventListener(ev, (e) => { e.preventDefault(); $('dropzone').classList.add('dragover'); }));
['dragleave', 'drop'].forEach((ev) => $('dropzone').addEventListener(ev, (e) => { e.preventDefault(); $('dropzone').classList.remove('dragover'); }));
$('dropzone').addEventListener('drop', (e) => handleFile(e.dataTransfer?.files?.[0]));

$('stripGpsBtn').onclick = () => {
  state.curr.gpsLat = '';
  state.curr.gpsLon = '';
  state.curr.gpsAlt = '';
  renderList();
  toast('GPS removed');
};
$('stripAllBtn').onclick = () => {
  state.curr = ExifEngine.emptyMeta();
  state.stripExtra = true;
  renderList();
  toast('All metadata cleared');
};
$('resetAllBtn').onclick = () => {
  state.curr = { ...state.orig };
  state.stripExtra = false;
  state.editingKey = null;
  renderList();
  toast('Reverted to original');
};
$('downloadBtn').onclick = () => {
  if (!state.buffer) return;
  try {
    const blob = ExifEngine.write(state.buffer, state.curr, state.stripExtra);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = state.fileName.replace(/\.jpe?g$/i, '') + '-clean.jpg';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast('Saved clean copy');
  } catch (err) {
    toast('Error: ' + err.message);
  }
};

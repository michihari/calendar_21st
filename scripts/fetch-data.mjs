// Supabase から読書・執筆の記録を取得し、パスフレーズで暗号化して書き出す（GitHub Actions 用）
import { writeFileSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';

const out = process.argv[2];
const { SUPABASE_URL: U, SUPABASE_SERVICE_KEY: K, SUPABASE_USER_ID: ID, DATA_PASSPHRASE: PW } = process.env;
if (!U || !K || !ID || !PW) {
  console.log('Secrets が未設定のため、連携データの生成をスキップします。');
  process.exit(0);
}

const H = { apikey: K, Authorization: 'Bearer ' + K };
const base = U.replace(/\/$/, '') + '/rest/v1/';
const get = async (path) => {
  const r = await fetch(base + path, { headers: H });
  if (!r.ok) throw new Error(path.split('?')[0] + ': ' + r.status + ' ' + (await r.text()));
  return r.json();
};
const all = async (table, sel) => {
  const rows = [];
  for (let o = 0; ; o += 1000) {
    const p = await get(`${table}?select=${sel}&user_id=eq.${ID}&order=id&limit=1000&offset=${o}`);
    rows.push(...p);
    if (p.length < 1000) break;
  }
  return rows;
};
const jst = (t) => new Date(t).toLocaleDateString('sv-SE', { timeZone: 'Asia/Tokyo' });

const rd = await get(`reading_data?select=data&user_id=eq.${ID}`);
const d = (rd[0] && rd[0].data) || {};
const books = Object.fromEntries((d.books || []).map((b) => [b.id, b]));
const logs = (d.sessions || []).map((x) => {
  const b = books[x.bookId] || {};
  return { id: 'rd-' + x.id, date: x.date, type: 'read', name: b.title || '（不明な本）', genre: b.genre, amt: x.pages || 0, ext: 1 };
});
const fin = (d.books || []).filter((b) => b.finishedDate)
  .map((b) => ({ id: 'fin-' + b.id, date: b.finishedDate, title: '読了：' + b.title, ext: 1 }));

const works = await all('shippitsu_works', 'id,name,category,completed_at');
const wk = Object.fromEntries(works.map((w) => [w.id, w]));
for (const w of works) {
  if (w.completed_at) fin.push({ id: 'wf-' + w.id, date: jst(w.completed_at), title: '完成：' + w.name, ext: 1, w: 1 });
}
const recs = await all('shippitsu_records', 'id,work_id,date,amount');
for (const r of recs) {
  const w = wk[r.work_id] || {};
  logs.push({ id: 'wr-' + r.id, date: r.date, type: 'write', name: w.name || '（不明な作品）', genre: w.category, amt: r.amount || 0, ext: 1 });
}

const payload = { generatedAt: new Date().toISOString(), logs, fin };
const salt = randomBytes(16), iv = randomBytes(12);
const key = pbkdf2Sync(PW, salt, 250000, 32, 'sha256');
const c = createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(JSON.stringify(payload), 'utf8'), c.final(), c.getAuthTag()]);
writeFileSync(out, JSON.stringify({ v: 1, salt: salt.toString('base64'), iv: iv.toString('base64'), data: ct.toString('base64') }));
console.log(`読書 ${logs.filter((l) => l.type === 'read').length} 件、執筆 ${recs.length} 件、読了/完成 ${fin.length} 件を暗号化して書き出しました。`);

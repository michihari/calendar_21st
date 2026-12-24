// Supabase から読書・執筆の記録を取得し、パスフレーズで暗号化して書き出す（GitHub Actions 用）
import { writeFileSync } from 'node:fs';
import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';

const out = process.argv[2];
const env = (k) => (process.env[k] || '').trim(); // コピー時に混ざった空白・改行を除く
const U = env('SUPABASE_URL'), K = env('SUPABASE_SERVICE_KEY'), ID = env('SUPABASE_USER_ID'), PW = env('DATA_PASSPHRASE');

const missing = [['SUPABASE_URL', U], ['SUPABASE_SERVICE_KEY', K], ['SUPABASE_USER_ID', ID], ['DATA_PASSPHRASE', PW]]
  .filter(([, v]) => !v).map(([k]) => k);
if (missing.length) {
  console.log('::warning::Secrets が未設定のため、連携データの生成をスキップします。未設定: ' + missing.join(', '));
  process.exit(0);
}

const fail = (msg) => { console.error('::error::' + msg); process.exit(1); };
if (!/^https:\/\/[a-z0-9-]+\.supabase\.co\/?$/i.test(U))
  fail('SUPABASE_URL の形式が違います。https://xxxx.supabase.co の形（末尾に /rest などを付けない）にしてください。');
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ID))
  fail('SUPABASE_USER_ID の形式が違います。Authentication → Users の「User UID」（xxxxxxxx-xxxx-… の36文字）を入れてください。');

// 新方式の secret キー（sb_secret_…）は apikey だけ、従来の service_role（eyJ…）は両方のヘッダーで送る
const H = K.startsWith('sb_') ? { apikey: K } : { apikey: K, Authorization: 'Bearer ' + K };
const base = U.replace(/\/$/, '') + '/rest/v1/';
// Supabase 側の時刻ずれ（PGRST303: JWT issued at future）は一時的なので、少し待って再試行する
const req = async (url) => {
  for (let i = 1; ; i++) {
    const r = await fetch(url, { headers: H });
    if (r.status !== 401 || i > 6 || !(await r.clone().text()).includes('PGRST303')) return r;
    console.log(`Supabase の時刻ずれ（PGRST303）のため、${i * 2} 秒待って再試行します（${i}/6）`);
    await new Promise((done) => setTimeout(done, i * 2000));
  }
};
const get = async (path) => {
  let r;
  try { r = await req(base + path); }
  catch (e) { fail('Supabase に接続できません（' + (e.cause?.code || e.message) + '）。SUPABASE_URL か、キーに余計な文字が入っていないか確認してください。'); }
  if (!r.ok) {
    const t = path.split('?')[0], body = (await r.text()).slice(0, 300);
    const hint = body.includes('42501') ? 'キーは正しく認識されています。ただし service_role にこのテーブルを読む権限がありません。Supabase の SQL Editor で「GRANT SELECT ON public.' + t + ' TO service_role;」を実行してください。'
      : r.status === 401 || r.status === 403 ? 'SUPABASE_SERVICE_KEY が違います（service_role のキーか、全文をコピーできているか確認）。'
      : r.status === 404 ? 'テーブル「' + t + '」が見つかりません。テーブル名を確認してください。' : '';
    fail(`テーブル「${t}」の取得に失敗しました（HTTP ${r.status}）。${hint} ${body}`);
  }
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

// 先に3つのテーブルをまとめて確認し、問題があれば一度にすべて報告する
const probe = async (table, col) => {
  try {
    const r = await req(`${base}${table}?select=${col}&limit=1`);
    if (r.ok) return null;
    return { table, status: r.status, body: (await r.text()).slice(0, 200) };
  } catch (e) { return { table, status: 0, body: String(e.cause?.code || e.message) }; }
};
const problems = (await Promise.all([['reading_data', 'user_id'], ['shippitsu_works', 'id'], ['shippitsu_records', 'id']].map(([t, c]) => probe(t, c)))).filter(Boolean);
if (problems.length) {
  const noPerm = problems.filter((p) => p.body.includes('42501'));
  const others = problems.filter((p) => !p.body.includes('42501'));
  let msg = '';
  if (noPerm.length) msg += 'キーは認識されていますが、service_role に読む権限がないテーブルがあります。Supabase の SQL Editor で次をまとめて実行してください： grant usage on schema public to service_role; ' + noPerm.map((p) => `grant select on public.${p.table} to service_role;`).join(' ');
  if (others.length) msg += ' ／ 権限以外の問題： ' + others.map((p) => `${p.table}: HTTP ${p.status} ${p.body}`).join(' ／ ');
  fail(msg);
}

const rd = await get(`reading_data?select=data&user_id=eq.${ID}`);
if (!rd.length) console.log('::warning::reading_data に、このユーザーIDの行がありません。SUPABASE_USER_ID を確認してください。');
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
// 予定の保存に使う URL と anon キー（暗号化したデータの中にだけ入れる）
const anon = env('SUPABASE_ANON_KEY');
const role = (() => { try { return JSON.parse(Buffer.from(anon.split('.')[1], 'base64url').toString()).role; } catch { return ''; } })();
if (!anon) console.log('::warning::SUPABASE_ANON_KEY が未登録のため、予定は Supabase に保存されません。');
else if (anon === K || anon.startsWith('sb_secret_') || role === 'service_role') console.log('::warning::SUPABASE_ANON_KEY に管理者用のキーが入っています。anon（公開）キーに入れ替えてください。今回は差し込みません。');
else payload.cfg = { url: U.replace(/\/$/, ''), key: anon };
const salt = randomBytes(16), iv = randomBytes(12);
const key = pbkdf2Sync(PW, salt, 250000, 32, 'sha256');
const c = createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(JSON.stringify(payload), 'utf8'), c.final(), c.getAuthTag()]);
writeFileSync(out, JSON.stringify({ v: 1, salt: salt.toString('base64'), iv: iv.toString('base64'), data: ct.toString('base64') }));
console.log(`読書 ${logs.filter((l) => l.type === 'read').length} 件、執筆 ${recs.length} 件、読了/完成 ${fin.length} 件を暗号化して書き出しました。`);

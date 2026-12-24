'use strict';
/*
 * HasslePay: сервер входа через Яндекс и VK ID (OAuth 2.0, authorization code).
 * Клиентские секреты остаются здесь и в браузер не попадают.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const cookieSession = require('cookie-session');

const {
  PORT = '3000',
  BASE_URL: RAW_BASE_URL,
  SESSION_SECRET,
  YANDEX_CLIENT_ID,
  YANDEX_CLIENT_SECRET,
  VK_CLIENT_ID,
  VK_CLIENT_SECRET,
  // Адреса VK ID вынесены в настройки: сверяйте их с актуальной документацией id.vk.com/docs
  VK_AUTHORIZE_URL = 'https://id.vk.ru/authorize',
  VK_TOKEN_URL = 'https://id.vk.ru/oauth2/auth',
  VK_USERINFO_URL = 'https://id.vk.ru/oauth2/user_info',
  TELEGRAM_CLIENT_ID,
  TELEGRAM_CLIENT_SECRET,
} = process.env;

if (!SESSION_SECRET || SESSION_SECRET.length < 16) {
  console.error('Задайте SESSION_SECRET (не короче 16 символов) в файле .env');
  process.exit(1);
}

// Адрес сайта: с https://, без слэша в конце. Из него строятся адреса возврата для провайдеров.
const BASE_URL = (RAW_BASE_URL || `http://localhost:${PORT}`).trim().replace(/\/+$/, '');
if (!/^https?:\/\/[^/\s]+$/.test(BASE_URL)) {
  console.error(`BASE_URL должен быть адресом сайта вида https://имя.onrender.com (сейчас: «${BASE_URL}»)`);
  process.exit(1);
}

/* ---------- HTTP-помощник ---------- */

async function postForm(url, params, extraHeaders = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...extraHeaders },
    body: new URLSearchParams(params),
  });
  const text = await res.text();
  let data = {};
  try { data = JSON.parse(text); } catch { /* ответ не JSON */ }
  if (!res.ok || data.error) {
    throw new Error(`${url} -> ${res.status} ${data.error || ''} ${data.error_description || ''}`.trim());
  }
  return data;
}

/* ---------- Проверка id_token от Telegram ---------- */

const TG_ISSUER = 'https://oauth.telegram.org';
let jwksCache = { keys: [], at: 0 };

async function getJwks(force) {
  if (!force && jwksCache.keys.length && Date.now() - jwksCache.at < 3600 * 1000) return jwksCache.keys;
  const res = await fetch(`${TG_ISSUER}/.well-known/jwks.json`, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`jwks -> ${res.status}`);
  const data = await res.json();
  jwksCache = { keys: data.keys || [], at: Date.now() };
  return jwksCache.keys;
}

const fromB64Url = (s) => Buffer.from(s, 'base64url');

// Проверяет подпись, издателя, адресата и срок действия. Возвращает данные пользователя из токена.
async function verifyTelegramIdToken(idToken) {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) throw new Error('id_token: неверный формат');
  const header = JSON.parse(fromB64Url(parts[0]).toString('utf8'));
  const claims = JSON.parse(fromB64Url(parts[1]).toString('utf8'));
  const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
  const sig = fromB64Url(parts[2]);

  let jwk = (await getJwks(false)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await getJwks(true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('id_token: ключ подписи не найден');

  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  let ok;
  if (header.alg === 'RS256') ok = crypto.verify('sha256', signed, key, sig);
  else if (header.alg === 'ES256') ok = crypto.verify('sha256', signed, { key, dsaEncoding: 'ieee-p1363' }, sig);
  else if (header.alg === 'EdDSA') ok = crypto.verify(null, signed, key, sig);
  else throw new Error(`id_token: алгоритм ${header.alg} не поддерживается`);
  if (!ok) throw new Error('id_token: подпись не сходится');

  const aud = (Array.isArray(claims.aud) ? claims.aud : [claims.aud]).map(String);
  if (claims.iss !== TG_ISSUER) throw new Error('id_token: неверный издатель');
  if (!aud.includes(String(TELEGRAM_CLIENT_ID))) throw new Error('id_token: токен выдан для другого приложения');
  if (!claims.exp || claims.exp * 1000 < Date.now()) throw new Error('id_token: срок действия истёк');
  return claims;
}

/* ---------- Провайдеры ---------- */

const providers = {
  yandex: {
    label: 'Яндекс',
    enabled: Boolean(YANDEX_CLIENT_ID && YANDEX_CLIENT_SECRET),
    authorizeUrl: 'https://oauth.yandex.ru/authorize',
    pkce: false,
    // Права (scope) задаются в настройках приложения на oauth.yandex.ru
    authorizeParams: () => ({ client_id: YANDEX_CLIENT_ID }),
    async exchange({ code }) {
      const data = await postForm('https://oauth.yandex.ru/token', {
        grant_type: 'authorization_code',
        code,
        client_id: YANDEX_CLIENT_ID,
        client_secret: YANDEX_CLIENT_SECRET,
      });
      return data.access_token;
    },
    async profile(token) {
      const res = await fetch('https://login.yandex.ru/info?format=json', {
        headers: { Authorization: `OAuth ${token}` },
      });
      if (!res.ok) throw new Error(`login.yandex.ru/info -> ${res.status}`);
      const u = await res.json();
      return { pid: String(u.id), name: u.display_name || u.real_name || u.login || `Яндекс ${u.id}` };
    },
  },

  vk: {
    label: 'VK',
    enabled: Boolean(VK_CLIENT_ID),
    authorizeUrl: VK_AUTHORIZE_URL,
    pkce: true, // VK ID требует PKCE
    authorizeParams: () => ({ client_id: VK_CLIENT_ID, scope: 'vkid.personal_info' }),
    async exchange({ code, redirectUri, verifier, deviceId, state }) {
      const body = {
        grant_type: 'authorization_code',
        code,
        code_verifier: verifier,
        client_id: VK_CLIENT_ID,
        device_id: deviceId,
        redirect_uri: redirectUri,
        state,
      };
      if (VK_CLIENT_SECRET) body.client_secret = VK_CLIENT_SECRET;
      const data = await postForm(VK_TOKEN_URL, body);
      return data.access_token;
    },
    async profile(token) {
      const data = await postForm(VK_USERINFO_URL, { client_id: VK_CLIENT_ID, access_token: token });
      const u = data.user || data;
      const pid = String(u.user_id || u.id || '');
      if (!pid) throw new Error('VK ID не вернул идентификатор пользователя');
      const name = [u.first_name, u.last_name].filter(Boolean).join(' ') || `VK ${pid}`;
      return { pid, name };
    },
  },

  telegram: {
    label: 'Telegram',
    enabled: Boolean(TELEGRAM_CLIENT_ID && TELEGRAM_CLIENT_SECRET),
    authorizeUrl: `${TG_ISSUER}/auth`,
    pkce: true,
    authorizeParams: () => ({ client_id: TELEGRAM_CLIENT_ID, scope: 'openid profile' }),
    // Вместо access_token возвращаем id_token: профиль берётся из него
    async exchange({ code, redirectUri, verifier }) {
      const basic = Buffer.from(`${TELEGRAM_CLIENT_ID}:${TELEGRAM_CLIENT_SECRET}`).toString('base64');
      const data = await postForm(`${TG_ISSUER}/token`, {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: TELEGRAM_CLIENT_ID,
        code_verifier: verifier,
      }, { Authorization: `Basic ${basic}` });
      return data.id_token;
    },
    async profile(idToken) {
      const c = await verifyTelegramIdToken(idToken);
      const pid = String(c.id || c.sub);
      return { pid, name: c.name || c.preferred_username || `Telegram ${pid}` };
    },
  },
};
const getProvider = (name) => (Object.hasOwn(providers, name) ? providers[name] : null);

/* ---------- Пользователи (файл для примера; в проде нужна база данных) ---------- */

const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return {}; }
}

// Первый вход создаёт аккаунт (регистрация), следующие входы находят его.
function upsertUser(provider, providerId, name) {
  const users = loadUsers();
  const key = `${provider}:${providerId}`;
  const now = new Date().toISOString();
  let isNew = false;
  if (!users[key]) {
    users[key] = { id: crypto.randomUUID(), provider, providerId, name, createdAt: now };
    isNew = true;
  }
  users[key].name = name;
  users[key].lastLoginAt = now;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
  return { user: users[key], isNew };
}

function safeEqual(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---------- Приложение ---------- */

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cookieSession({
  name: 'igrolavka',
  keys: [SESSION_SECRET],
  maxAge: 7 * 24 * 3600 * 1000,
  httpOnly: true,
  sameSite: 'lax',
  secure: BASE_URL.startsWith('https://'),
}));
app.use((req, res, next) => { res.set('X-Content-Type-Options', 'nosniff'); next(); });

// Страница площадки: тот же файл, что в артефакте, обёрнутый в документ
const page = fs.readFileSync(path.join(__dirname, 'page.html'), 'utf8');
const html = '<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n<meta name="1plat" content="3296">\n'
  + '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n'
  + '<link rel="icon" type="image/png" href="/brand/favicon.png">\n<meta name="theme-color" content="#05080f">\n'
  + '<style>html{color-scheme:dark;background:#05080f}body{margin:0;font-size:14px}</style>\n</head>\n'
  + page + '\n</html>';
app.get('/', (req, res) => res.type('html').send(html));

// Кто сейчас вошёл. Страница вызывает это при загрузке и понимает, что работает сервер.
const PAYMENTS = ['off', 'live'].includes(process.env.PAYMENTS) ? process.env.PAYMENTS : 'demo'; // demo | live | off
const METHODS=['Банковская карта','СБП','ЮMoney'];
const ICON_DIR = path.join(__dirname, 'public', 'icons');
const AVA_DIR = path.join(DATA_DIR, 'avatars');
const WALLETS_FILE = path.join(DATA_DIR, 'wallets.json');
const needUser = (req, res, next) => {
  const su = req.session && req.session.user;
  if (!su) return res.status(401).json({ error: 'Войдите в аккаунт' });
  const e = userEntry(su.id);
  if (e && e.u.banned) return res.status(403).json({ error: 'Аккаунт заблокирован' });
  next();
};

function listIcons() {
  const out = {};
  try { for (const f of fs.readdirSync(ICON_DIR)) { const m = /^([a-z0-9]+)\.(png|webp|jpg|svg)$/.exec(f); if (m) out[m[1]] = `/icons/${f}`; } } catch { /* папки нет */ }
  return out;
}
app.use('/brand', express.static(path.join(__dirname, 'public', 'brand'), { maxAge: '1d', index: false }));
app.use('/icons', express.static(ICON_DIR, { maxAge: '1h', index: false }));
app.use('/avatars', express.static(AVA_DIR, { maxAge: '1d', index: false }));

// Кто сейчас вошёл. Страница вызывает это при загрузке и понимает, что работает сервер.
app.get('/api/me', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const su = req.session && req.session.user;
  let user = null;
  if (su) {
    const r = Object.values(loadUsers()).find((u) => u.id === su.id);
    user = { ...su, avatar: r && r.avatar ? `/avatars/${r.avatar}?v=${r.avatarAt}` : null };
    if (r && r.banned) { req.session = null; user = null; }
  }
  res.json({ user, icons: listIcons(), payments: PAYMENTS, admin: Boolean(user) && isAdmin(req) });
});

/* ---------- Аватарки ---------- */
function sniff(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg';
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (b.subarray(0, 4).toString('latin1') === 'RIFF' && b.subarray(8, 12).toString('latin1') === 'WEBP') return 'webp';
  return null;
}
function setAvatar(id, file) {
  const us = loadUsers();
  const k = Object.keys(us).find((x) => us[x].id === id);
  if (!k) return null;
  if (us[k].avatar) fs.rmSync(path.join(AVA_DIR, us[k].avatar), { force: true });
  if (file) { us[k].avatar = file; us[k].avatarAt = Date.now(); } else { delete us[k].avatar; delete us[k].avatarAt; }
  fs.writeFileSync(USERS_FILE, JSON.stringify(us, null, 2));
  return us[k];
}
app.post('/api/avatar', needUser, express.raw({ type: 'image/*', limit: '1mb' }), (req, res) => {
  const ext = Buffer.isBuffer(req.body) && sniff(req.body);
  if (!ext) return res.status(400).json({ error: 'Нужен файл JPEG, PNG или WebP до 1 МБ' });
  fs.mkdirSync(AVA_DIR, { recursive: true });
  const file = `${req.session.user.id}-${Date.now()}.${ext}`;
  fs.writeFileSync(path.join(AVA_DIR, file), req.body);
  const u = setAvatar(req.session.user.id, file);
  res.json({ avatar: `/avatars/${file}?v=${u.avatarAt}` });
});
app.delete('/api/avatar', needUser, (req, res) => { setAvatar(req.session.user.id, null); res.status(204).end(); });

/* ---------- Баланс: пополнение, вывод, оплата ---------- */

function applyW(w,op,b){
  const amt=Math.floor(Number(b.amount));
  if(!(amt>0))return 'Введите сумму';
  const at=new Date().toISOString();
  if(op==='deposit'){
    if(PAYMENTS!=='demo')return 'Приём платежей пока не подключён';
    if(amt<10||amt>100000)return 'Сумма от 10 до 100 000 ₽';
    if(!METHODS.includes(b.method))return 'Выберите способ';
    w.balance+=amt;w.tx.unshift({t:'deposit',amt,m:b.method,at,s:'Зачислено'});
  }else if(op==='withdraw'){
    if(PAYMENTS!=='demo')return 'Вывод средств пока не подключён';
    if(!METHODS.includes(b.method))return 'Выберите способ';
    if(amt<100)return 'Минимум для вывода 100 ₽';
    if(amt>w.balance)return 'Недостаточно средств';
    const d=String(b.details||'').replace(/\s/g,'');
    if(d.length<5||d.length>30)return 'Проверьте реквизиты';
    w.balance-=amt;w.tx.unshift({t:'withdraw',amt,m:b.method,mask:'…'+d.slice(-4),at,s:'Заявка создана'});
  }else if(op==='pay'){
    if(amt>w.balance)return 'Недостаточно средств на балансе';
    w.balance-=amt;w.tx.unshift({t:'pay',amt,m:'Заказ №'+(Number(b.order)||0),at,s:'Оплачено'});
  }else return 'Неизвестная операция';
  w.tx=w.tx.slice(0,100);return null;
}

function loadWallets() { try { return JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8')); } catch { return {}; } }
app.get('/api/wallet', needUser, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(loadWallets()[req.session.user.id] || { balance: 0, tx: [] });
});
app.post('/api/wallet/:op', needUser, express.json({ limit: '2kb' }), (req, res) => {
  const all = loadWallets();
  const id = req.session.user.id;
  const w = all[id] || { balance: 0, tx: [] };
  const err = applyW(w, req.params.op, req.body || {});
  if (err) return res.status(400).json({ error: err });
  all[id] = w;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(WALLETS_FILE, JSON.stringify(all, null, 2));
  res.json(w);
});

// Шаг 1: отправляем пользователя на страницу согласия провайдера
app.get('/auth/:provider', (req, res) => {
  const name = req.params.provider;
  const p = getProvider(name);
  if (!p || !p.enabled) return res.status(404).type('text').send('Этот способ входа не настроен на сервере.');

  const state = crypto.randomBytes(16).toString('hex');
  const oauth = { provider: name, state };
  const params = {
    response_type: 'code',
    redirect_uri: `${BASE_URL}/auth/${name}/callback`,
    state,
    ...p.authorizeParams(),
  };
  if (p.pkce) {
    oauth.verifier = crypto.randomBytes(32).toString('base64url');
    params.code_challenge = crypto.createHash('sha256').update(oauth.verifier).digest('base64url');
    params.code_challenge_method = 'S256';
  }
  req.session.oauth = oauth;
  res.redirect(`${p.authorizeUrl}?${new URLSearchParams(params)}`);
});

// Шаг 2: провайдер вернул пользователя с кодом. Меняем код на токен и читаем профиль.
app.get('/auth/:provider/callback', async (req, res) => {
  const name = req.params.provider;
  const p = getProvider(name);
  const saved = req.session && req.session.oauth;
  if (req.session) req.session.oauth = null;

  const fail = (why) => {
    console.warn('[auth]', name, why);
    res.redirect('/?auth_error=' + encodeURIComponent(why));
  };

  if (!p || !p.enabled) return fail('provider');
  if (req.query.error) return fail(String(req.query.error).slice(0, 40));
  if (!saved || saved.provider !== name || !saved.state
      || !safeEqual(saved.state, String(req.query.state || ''))) return fail('state');
  const code = String(req.query.code || '');
  if (!code) return fail('code');

  try {
    const token = await p.exchange({
      code,
      redirectUri: `${BASE_URL}/auth/${name}/callback`,
      verifier: saved.verifier,
      deviceId: String(req.query.device_id || ''),
      state: saved.state,
    });
    if (!token) throw new Error('провайдер не вернул токен');
    const prof = await p.profile(token);
    const { user } = upsertUser(name, prof.pid, prof.name);
    if (user.banned) return fail('banned');
    req.session.user = { id: user.id, provider: name, name: user.name };
    res.redirect('/');
  } catch (err) {
    console.error('[auth]', name, err.message);
    fail('exchange');
  }
});

app.post('/auth/logout', (req, res) => {
  req.session = null;
  res.status(204).end();
});

/* ---------- Postback: платёжная система сообщает результат оплаты ---------- */
// Адрес для настроек провайдера: BASE_URL/payment/postback (включается PAYMENTS=live и PAYMENT_SECRET в .env)
const PAYMENTS_FILE = path.join(DATA_DIR, 'payments.json');
const loadPayments = () => { try { return JSON.parse(fs.readFileSync(PAYMENTS_FILE, 'utf8')); } catch { return {}; } };
const savePayments = (p) => { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(PAYMENTS_FILE, JSON.stringify(p, null, 2)); };

// Шаг 1: сайт создаёт ожидающий платёж. paymentId нужно передать провайдеру (metadata / InvId / order_id).
app.post('/api/payments', needUser, express.json({ limit: '2kb' }), (req, res) => {
  if (PAYMENTS !== 'live') return res.status(400).json({ error: 'Приём платежей не включён' });
  const amount = Math.floor(Number((req.body || {}).amount));
  if (!(amount >= 10 && amount <= 100000)) return res.status(400).json({ error: 'Сумма от 10 до 100 000 ₽' });
  const all = loadPayments();
  const id = crypto.randomUUID();
  all[id] = { id, userId: req.session.user.id, amount, status: 'pending', createdAt: new Date().toISOString() };
  savePayments(all);
  // TODO провайдера: создать платёж у него с этим id и вернуть клиенту ссылку на оплату (confirmation_url).
  res.json({ paymentId: id });
});

// Шаг 2: провайдер вызывает этот адрес сам (сервер к серверу). Тело JSON: { payment_id, status: "success"|"fail", amount }.
// Подпись: заголовок X-Signature = HMAC-SHA256(тело, PAYMENT_SECRET) в hex. У каждого провайдера своя схема проверки, подгоните её (см. README).
app.post('/payment/postback', express.raw({ type: '*/*', limit: '10kb' }), (req, res) => {
  const secret = process.env.PAYMENT_SECRET;
  if (PAYMENTS !== 'live' || !secret) return res.status(503).end();
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const want = crypto.createHmac('sha256', secret).update(raw).digest('hex');
  if (!safeEqual(String(req.get('x-signature') || '').toLowerCase(), want)) return res.status(403).end();
  let d;
  try { d = JSON.parse(raw.toString('utf8')); } catch { return res.status(400).end(); }
  const all = loadPayments();
  const pay = all[String(d.payment_id)];
  if (!pay) return res.status(404).end();
  if (pay.status !== 'pending') return res.status(200).type('text').send('OK'); // повтор уведомления: второй раз не зачисляем
  const at = new Date().toISOString();
  if (d.status === 'success') {
    if (Math.floor(Number(d.amount)) !== pay.amount) {
      pay.status = 'mismatch'; pay.finishedAt = at; savePayments(all);
      console.warn('[postback] сумма не совпала', pay.id);
      return res.status(409).end();
    }
    pay.status = 'paid'; pay.finishedAt = at;
    savePayments(all); // сначала фиксируем статус, чтобы повтор не зачислил дважды
    const ws = loadWallets();
    const w = ws[pay.userId] || { balance: 0, tx: [] };
    w.balance += pay.amount;
    w.tx.unshift({ t: 'deposit', amt: pay.amount, m: 'СБП', at, s: 'Зачислено' });
    w.tx = w.tx.slice(0, 100);
    ws[pay.userId] = w;
    fs.writeFileSync(WALLETS_FILE, JSON.stringify(ws, null, 2));
  } else {
    pay.status = 'failed'; pay.finishedAt = at; savePayments(all);
  }
  res.status(200).type('text').send('OK');
});

/* ---------- Поддержка и админка ---------- */
// ADMINS в .env: ключи вида provider:providerId (как в data/users.json) или id пользователя, через запятую
const ADMINS = (process.env.ADMINS || '').split(',').map((x) => x.trim()).filter(Boolean);
const TICKETS_FILE = path.join(DATA_DIR, 'tickets.json');
const loadTickets = () => { try { return JSON.parse(fs.readFileSync(TICKETS_FILE, 'utf8')); } catch { return {}; } };
const saveTickets = (t) => { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(TICKETS_FILE, JSON.stringify(t, null, 2)); };
function userEntry(id) {
  const us = loadUsers();
  const k = Object.keys(us).find((x) => us[x].id === id);
  return k ? { key: k, u: us[k] } : null;
}
const isAdminEntry = (e) => Boolean(e) && (ADMINS.includes(e.key) || ADMINS.includes(e.u.id));
const isAdmin = (req) => { const su = req.session && req.session.user; return Boolean(su) && isAdminEntry(userEntry(su.id)); };
const needAdmin = (req, res, next) => (isAdmin(req) ? next() : res.status(403).json({ error: 'Нет доступа' }));
const jsonBody = express.json({ limit: '8kb' });
const cleanText = (v, n) => String(v || '').trim().slice(0, n);

// Пользователь: свои обращения
app.get('/api/support', needUser, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(Object.values(loadTickets()).filter((t) => t.userId === req.session.user.id).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)));
});
app.post('/api/support', needUser, jsonBody, (req, res) => {
  const subject = cleanText((req.body || {}).subject, 100);
  const text = cleanText((req.body || {}).text, 2000);
  if (!subject || !text) return res.status(400).json({ error: 'Заполните тему и сообщение' });
  const all = loadTickets();
  const uid = req.session.user.id;
  if (Object.values(all).filter((t) => t.userId === uid && t.status === 'open').length >= 5) {
    return res.status(429).json({ error: 'Слишком много открытых обращений. Дождитесь ответа по текущим.' });
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  all[id] = { id, userId: uid, userName: req.session.user.name, subject, status: 'open', createdAt: now, updatedAt: now, msgs: [{ from: 'user', text, at: now }] };
  saveTickets(all);
  res.json(all[id]);
});
app.post('/api/support/:id', needUser, jsonBody, (req, res) => {
  const all = loadTickets();
  const t = Object.hasOwn(all, req.params.id) ? all[req.params.id] : null;
  if (!t || t.userId !== req.session.user.id) return res.status(404).json({ error: 'Обращение не найдено' });
  const text = cleanText((req.body || {}).text, 2000);
  if (!text) return res.status(400).json({ error: 'Введите сообщение' });
  if (t.msgs.length >= 200) return res.status(429).json({ error: 'В обращении слишком много сообщений. Создайте новое.' });
  t.msgs.push({ from: 'user', text, at: new Date().toISOString() });
  t.status = 'open';
  t.updatedAt = t.msgs[t.msgs.length - 1].at;
  saveTickets(all);
  res.json(t);
});

// Админка
const adminHtml = fs.readFileSync(path.join(__dirname, 'admin.html'), 'utf8');
app.get('/admin', (req, res) => {
  if (!isAdmin(req)) return res.status(403).type('text').send('Нет доступа. Войдите на сайт под аккаунтом администратора.');
  res.set({ 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'" });
  res.type('html').send(adminHtml);
});
app.get('/api/admin/overview', needUser, needAdmin, (req, res) => {
  const us = Object.values(loadUsers()), pays = Object.values(loadPayments()), ws = Object.values(loadWallets());
  const paid = pays.filter((p) => p.status === 'paid');
  res.json({
    users: us.length, banned: us.filter((u) => u.banned).length,
    openTickets: Object.values(loadTickets()).filter((t) => t.status === 'open').length,
    paidCount: paid.length, paidSum: paid.reduce((a, p) => a + p.amount, 0),
    pending: pays.filter((p) => p.status === 'pending').length, walletTotal: ws.reduce((a, w) => a + w.balance, 0),
  });
});
app.get('/api/admin/tickets', needUser, needAdmin, (req, res) => {
  const rank = (t) => (t.status === 'open' ? 0 : 1);
  res.json(Object.values(loadTickets()).sort((a, b) => rank(a) - rank(b) || b.updatedAt.localeCompare(a.updatedAt)).slice(0, 300));
});
app.post('/api/admin/tickets/:id', needUser, needAdmin, jsonBody, (req, res) => {
  const all = loadTickets();
  const t = Object.hasOwn(all, req.params.id) ? all[req.params.id] : null;
  if (!t) return res.status(404).json({ error: 'Обращение не найдено' });
  const b = req.body || {};
  const text = cleanText(b.text, 2000);
  const now = new Date().toISOString();
  if (text) t.msgs.push({ from: 'admin', text, at: now });
  if (typeof b.close === 'boolean') t.status = b.close ? 'closed' : 'open';
  else if (text) t.status = 'open';
  t.updatedAt = now;
  saveTickets(all);
  res.json(t);
});
app.get('/api/admin/users', needUser, needAdmin, (req, res) => {
  const ws = loadWallets();
  res.json(Object.entries(loadUsers()).map(([key, u]) => ({
    id: u.id, name: u.name, provider: u.provider, createdAt: u.createdAt, lastLoginAt: u.lastLoginAt,
    banned: Boolean(u.banned), admin: isAdminEntry({ key, u }), balance: (ws[u.id] || {}).balance || 0,
  })).sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).slice(0, 500));
});
app.post('/api/admin/users/:id/ban', needUser, needAdmin, jsonBody, (req, res) => {
  const us = loadUsers();
  const k = Object.keys(us).find((x) => us[x].id === req.params.id);
  if (!k) return res.status(404).json({ error: 'Пользователь не найден' });
  if (isAdminEntry({ key: k, u: us[k] })) return res.status(400).json({ error: 'Администратора заблокировать нельзя' });
  if ((req.body || {}).banned) us[k].banned = true; else delete us[k].banned;
  fs.writeFileSync(USERS_FILE, JSON.stringify(us, null, 2));
  res.json({ ok: true });
});
app.get('/api/admin/payments', needUser, needAdmin, (req, res) => {
  res.json(Object.values(loadPayments()).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 200));
});

/* ---------- Подтверждение домена для платёжной системы ---------- */
// Файлы shop-verification-XXXX.txt из папки public/verify отдаются из корня сайта: https://ваш-домен/shop-verification-XXXX.txt
const VERIFY_DIR = path.join(__dirname, 'public', 'verify');
app.get(/^\/(shop-verification-[A-Za-z0-9]+\.txt)$/, (req, res) => {
  // Содержимое можно не класть в файл, а задать переменной окружения VERIFY_TOKENS (через запятую), например shop-verification-oE2nKlYy7B
  const token = req.params[0].replace(/\.txt$/, '');
  const fromEnv = (process.env.VERIFY_TOKENS || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (fromEnv.includes(token)) return res.type('text/plain').send(token);
  fs.readFile(path.join(VERIFY_DIR, req.params[0]), 'utf8', (err, text) => {
    if (err) return res.status(404).type('text').send('Not found');
    res.type('text/plain').send(text);
  });
});

/* ---------- Страницы результата оплаты ---------- */
// Адреса для настроек платёжной системы: успех BASE_URL/payment/success, ошибка BASE_URL/payment/fail
const FAIL_REASONS = {
  cancel: ['Вы отменили оплату', 'Деньги не списаны. Можно вернуться и попробовать снова.'],
  declined: ['Банк отклонил платёж', 'Проверьте остаток и лимиты по карте или попробуйте другой способ, например СБП.'],
  expired: ['Время на оплату вышло', 'Счёт действует ограниченное время. Создайте новый платёж.'],
  error: ['Платёж не прошёл', 'Что-то пошло не так на стороне платёжной системы. Деньги не списаны, а если списались, вернутся банком.'],
};
function resultPage(ok, reasonKey) {
  const [title, text] = ok
    ? ['Платёж принят', 'Деньги зачисляются после подтверждения банка, обычно это занимает до пары минут. Баланс обновится сам.']
    : (FAIL_REASONS[reasonKey] || FAIL_REASONS.error);
  const color = ok ? '#1fa971' : '#d6453a';
  const icon = ok ? '✓' : '✕';
  return '<!doctype html><html lang="ru"><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
    + `<title>${title}: HasslePay</title>`
    + '<link rel="icon" type="image/png" href="/brand/favicon.png">'
    + '<style>:root{color-scheme:dark;--bg:#05080f;--s:#0b1322;--ink:#eef4ff;--mut:#8da2c0;--line:#1a2b48;--acc:#1d78f5}'
    + 'body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}'
    + '.c{max-width:420px;width:100%;background:var(--s);border:1px solid var(--line);border-radius:14px;padding:28px 24px;text-align:center}'
    + `.i{width:64px;height:64px;border-radius:50%;display:grid;place-items:center;margin:0 auto 14px;background:${color};color:#fff;font-size:32px;font-weight:700}`
    + 'h1{font-size:22px;margin:0 0 8px}p{color:var(--mut);margin:0 0 16px}'
    + '.b{font-size:26px;font-weight:700;margin:0 0 16px}'
    + '.btn{display:inline-block;padding:11px 18px;border-radius:8px;background:var(--acc);color:#fff;text-decoration:none;font-weight:600;margin:4px}'
    + '.btn.g{background:transparent;color:var(--ink);border:1px solid var(--line)}</style>'
    + `<main class="c" role="status"><img src="/brand/logo-128.png" alt="HasslePay" width="64" height="64" style="border-radius:50%;margin:0 auto 18px;display:block"><div class="i" aria-hidden="true">${icon}</div><h1>${title}</h1><p>${text}</p>`
    + (ok ? '<div class="b" id="bal" hidden></div>' : '')
    + (ok ? '<a class="btn" href="/">Вернуться на сайт</a>'
          : '<a class="btn" href="/#fin">Попробовать снова</a><a class="btn g" href="/">На главную</a>')
    + '</main>'
    + (ok ? '<script>(function(){var n=0;function go(){fetch("/api/wallet",{credentials:"same-origin"}).then(function(r){return r.ok?r.json():null}).then(function(w){'
      + 'if(w){var b=document.getElementById("bal");b.hidden=false;b.textContent="Баланс: "+new Intl.NumberFormat("ru-RU").format(w.balance)+"\u00a0₽"}'
      + 'if(++n<6)setTimeout(go,4000)}).catch(function(){})}go()})()</script>' : '')
    + '</html>';
}
app.get('/payment/success', (req, res) => { res.set('Cache-Control', 'no-store').type('html').send(resultPage(true)); });
app.get('/payment/fail', (req, res) => { res.set('Cache-Control', 'no-store').type('html').send(resultPage(false, String(req.query.reason || ''))); });

app.listen(Number(PORT), () => {
  const on = Object.entries(providers).filter(([, p]) => p.enabled).map(([, p]) => p.label);
  console.log(`HasslePay: ${BASE_URL}`);
  console.log(`Настроен вход: ${on.length ? on.join(', ') : 'ни один провайдер (заполните .env)'}`);
  // Эти адреса должны точно совпадать с теми, что записаны в настройках приложений у провайдеров
  for (const [id, p] of Object.entries(providers)) {
    if (p.enabled) console.log(`  ${p.label}: адрес возврата ${BASE_URL}/auth/${id}/callback`);
  }
});

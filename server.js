'use strict';
/*
 * ИгроЛавка: сервер входа через Яндекс и VK ID (OAuth 2.0, authorization code).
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
const html = '<!doctype html>\n<html lang="ru">\n<meta charset="utf-8">\n'
  + '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n'
  + '<style>html{color-scheme:light}body{margin:0;font-size:14px}</style>\n'
  + page + '\n</html>';
app.get('/', (req, res) => res.type('html').send(html));

// Кто сейчас вошёл. Страница вызывает это при загрузке и понимает, что работает сервер.
app.get('/api/me', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ user: (req.session && req.session.user) || null });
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

app.listen(Number(PORT), () => {
  const on = Object.entries(providers).filter(([, p]) => p.enabled).map(([, p]) => p.label);
  console.log(`ИгроЛавка: ${BASE_URL}`);
  console.log(`Настроен вход: ${on.length ? on.join(', ') : 'ни один провайдер (заполните .env)'}`);
  // Эти адреса должны точно совпадать с теми, что записаны в настройках приложений у провайдеров
  for (const [id, p] of Object.entries(providers)) {
    if (p.enabled) console.log(`  ${p.label}: адрес возврата ${BASE_URL}/auth/${id}/callback`);
  }
});

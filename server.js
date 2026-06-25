/* ============================================================
   ЛавашОК — backend на Express.
   • сайт + статика (favicon, og-image)
   • корзина и заказы:        POST /api/order   (валидация zod, антиспам)
   • конфиг фронтенда:        GET  /api/config
   • онлайн-оплата ЮKassa:    создаётся при payment=online
   • возврат/статус оплаты:   GET  /payment-return, /api/payment-status
   • вебхук ЮKassa:           POST /api/yookassa-webhook (проверка IP)
   • админка (сессии):        GET  /admin, /admin/login, ...
   Безопасность: helmet, сессии, bcrypt-хеш пароля, rate-limit.
   Запуск:  npm install  &&  npm start
   ============================================================ */
'use strict';

require('dotenv').config();

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const { z } = require('zod');

const store = require('./lib/store');
const menu = require('./lib/menu');
const settings = require('./lib/settings');
const promo = require('./lib/promo');
const yookassa = require('./lib/yookassa');
const yandex = require('./lib/yandex-delivery');

const app = express();
const PORT = process.env.PORT || 3000;
const FREE_DELIVERY_FROM = parseInt(process.env.FREE_DELIVERY_FROM || '500', 10);
const TRACK_STAGES = ['accepted', 'cooking', 'delivering', 'delivered', 'canceled'];

/* ── Конфигурация безопасности ───────────────────────────── */
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS_HASH = process.env.ADMIN_PASS_HASH ||
  bcrypt.hashSync(process.env.ADMIN_PASS || 'lavashok', 10);
const USING_DEFAULT_PASS = !process.env.ADMIN_PASS_HASH &&
  (!process.env.ADMIN_PASS || process.env.ADMIN_PASS === 'lavashok');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const IS_HTTPS = /^https:/i.test(process.env.PUBLIC_URL || '');

app.set('trust proxy', true);

/* Заголовки безопасности. CSP разрешает inline-стили/скрипты,
   т.к. вёрстка и JS встроены в HTML; домены Яндекс.Метрики — на будущее. */
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'", "'unsafe-inline'", 'https://mc.yandex.ru'],
      'script-src-attr': ["'unsafe-inline'"],   // разрешаем inline-обработчики onclick=...
      'style-src': ["'self'", "'unsafe-inline'"],
      'img-src': ["'self'", 'data:', 'https:'],
      'connect-src': ["'self'", 'https://mc.yandex.ru'],
      'form-action': ["'self'"],
      'frame-src': ["'self'", 'https://yookassa.ru', 'https://yoomoney.ru'],
      'upgrade-insecure-requests': null
    }
  },
  crossOriginEmbedderPolicy: false
}));

app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: true, limit: '64kb' }));

app.use(session({
  name: 'lavashok.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: IS_HTTPS, maxAge: 1000 * 60 * 60 * 8 }
}));

/* Статика публичных ассетов: /favicon.svg, /og-image.svg. */
app.use(express.static(path.join(__dirname, 'assets'), { index: false }));
app.use('/img', express.static(path.join(__dirname, 'img')));

/* Загруженные фото блюд хранятся в data/uploads (переживают пересборку контейнера). */
const UPLOAD_DIR = path.join(require('./lib/paths').DATA_DIR, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });
app.use('/uploads', express.static(UPLOAD_DIR));

const upload = multer({
  storage: multer.diskStorage({
    destination: function (req, file, cb) { cb(null, UPLOAD_DIR); },
    filename: function (req, file, cb) {
      const ext = (path.extname(file.originalname || '') || '.jpg').toLowerCase().slice(0, 6);
      cb(null, Date.now().toString(36) + '-' + crypto.randomBytes(4).toString('hex') + ext);
    }
  }),
  limits: { fileSize: 4 * 1024 * 1024 }, // до 4 МБ
  fileFilter: function (req, file, cb) {
    cb(null, /^image\/(jpeg|png|webp|gif)$/.test(file.mimetype));
  }
});

/* ── Вспомогательное ─────────────────────────────────────── */
function isValidPhone(phone) {
  return String(phone || '').replace(/\D/g, '').length >= 11;
}
function clientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
    .toString().split(',')[0].trim();
}

/* Универсальный счётчик попыток по ключу (IP) для rate-limit. */
function makeLimiter(windowMs, max) {
  const hits = new Map();
  return function (key) {
    const now = Date.now();
    const arr = (hits.get(key) || []).filter(function (t) { return now - t < windowMs; });
    arr.push(now);
    hits.set(key, arr);
    return arr.length <= max;
  };
}
const orderLimit = makeLimiter(10 * 60 * 1000, 6);   // 6 заказов / 10 мин с IP

/* Анти-брутфорс входа: после 5 неудач — прогрессивная блокировка по IP. */
const loginFails = new Map();
function loginBlockedSec(ip) {
  const e = loginFails.get(ip);
  if (e && e.lockUntil > Date.now()) return Math.ceil((e.lockUntil - Date.now()) / 1000);
  return 0;
}
function loginFail(ip) {
  const e = loginFails.get(ip) || { count: 0, lockUntil: 0 };
  e.count++;
  if (e.count >= 5) {
    const lockSec = Math.min(30 * Math.pow(2, e.count - 5), 900); // 30с,60,120… до 15 мин
    e.lockUntil = Date.now() + lockSec * 1000;
  }
  loginFails.set(ip, e);
}
function loginReset(ip) { loginFails.delete(ip); }

/* Сессионная авторизация админа. */
function requireAdmin(req, res, next) {
  if (req.session && req.session.admin) return next();
  if (req.path.indexOf('/api/') === 0) return res.status(401).json({ ok: false, error: 'auth' });
  return res.redirect('/admin/login');
}

/* Проверка, что вебхук пришёл с IP ЮKassa. */
const YOOKASSA_IPS = [
  '185.71.76.0/27', '185.71.77.0/27', '77.75.153.0/25',
  '77.75.156.11', '77.75.156.35', '77.75.154.128/25', '2a02:5180::/32'
];
function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(function (x) { return isNaN(x); })) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
function ipAllowed(ip, list) {
  const norm = String(ip || '').replace(/^::ffff:/, '');
  if (norm.indexOf(':') !== -1) return true; // IPv6 не проверяем строго
  const ipi = ipv4ToInt(norm);
  if (ipi == null) return false;
  return list.some(function (entry) {
    if (entry.indexOf(':') !== -1) return false;
    if (entry.indexOf('/') === -1) return entry === norm;
    const parts = entry.split('/');
    const baseI = ipv4ToInt(parts[0]);
    const bits = Number(parts[1]);
    if (baseI == null) return false;
    const mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0;
    return (ipi & mask) === (baseI & mask);
  });
}

/* ── Real-time (Server-Sent Events) ──────────────────────── */
let adminClients = [];          // [res]
let trackClients = [];          // [{ res, token }]

function sseInit(res) {
  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  if (res.flushHeaders) res.flushHeaders();
  res.write('retry: 5000\n\n');
}
function sseSend(res, event, data) {
  try { res.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n'); } catch (e) { /* закрыт */ }
}

function trackPayload(order) {
  return {
    id: order.id,
    track: order.track || 'accepted',
    total: order.total,
    itemsCount: (order.items || []).reduce(function (s, i) { return s + (i.qty || 0); }, 0),
    createdAt: order.createdAt,
    payment: order.payment,
    yandexTrackUrl: order.yandexTrackUrl || ''
  };
}

/* Оповестить о любом изменении заказа: админку (рефреш) и окно клиента (статус). */
function notifyOrderChanged(order) {
  if (!order) return;
  adminClients.forEach(function (res) { sseSend(res, 'orders', { id: order.id }); });
  if (order.trackToken) {
    trackClients.forEach(function (c) {
      if (c.token === order.trackToken) sseSend(c.res, 'update', trackPayload(order));
    });
  }
}

app.get('/api/admin/stream', requireAdmin, function (req, res) {
  sseInit(res);
  adminClients.push(res);
  const ping = setInterval(function () { try { res.write(': ping\n\n'); } catch (e) {} }, 25000);
  req.on('close', function () { clearInterval(ping); adminClients = adminClients.filter(function (r) { return r !== res; }); });
});

app.get('/api/track/stream', function (req, res) {
  const token = String(req.query.t || '');
  sseInit(res);
  const client = { res: res, token: token };
  trackClients.push(client);
  const ping = setInterval(function () { try { res.write(': ping\n\n'); } catch (e) {} }, 25000);
  req.on('close', function () { clearInterval(ping); trackClients = trackClients.filter(function (c) { return c !== client; }); });
});

/* ── Публичный сайт ──────────────────────────────────────── */
app.get('/', function (req, res) {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/api/config', function (req, res) {
  const s = settings.get();
  res.json({
    ok: true,
    onlinePayment: yookassa.isConfigured(),
    freeDeliveryFrom: Number(s.freeDeliveryFrom) || FREE_DELIVERY_FROM,
    yandexDelivery: yandex.isConfigured()
  });
});

/* Публичные настройки заведения для сайта. */
app.get('/api/settings', function (req, res) {
  res.json({ ok: true, settings: settings.get() });
});

/* Публичное меню для витрины сайта. */
app.get('/api/menu', function (req, res) {
  res.json({ ok: true, items: menu.publicList(), categories: menu.CATEGORIES });
});

/* Проверка промокода (превью скидки). Сумма считается по меню на сервере. */
app.post('/api/promo/check', function (req, res) {
  const b = req.body || {};
  const rawItems = Array.isArray(b.items) ? b.items : [];
  let subtotal = 0;
  rawItems.forEach(function (it) {
    const m = menu.byId(it && it.id);
    const qty = Math.min(Math.max(parseInt(it && it.qty, 10) || 0, 1), 99);
    if (m) subtotal += m.price * qty;
  });
  const r = promo.validate(b.code, subtotal);
  if (!r.ok) return res.status(400).json({ ok: false, error: r.error });
  res.json({ ok: true, discount: r.discount, code: r.code, label: r.label, subtotal: subtotal, total: subtotal - r.discount });
});

/* Схема валидации заказа. */
const orderSchema = z.object({
  name: z.string().max(200).optional().default(''),
  phone: z.string().min(1).max(40),
  comment: z.string().max(2000).optional().default(''),
  payment: z.enum(['cash', 'online']).optional().default('cash'),
  items: z.array(z.object({
    id: z.string().max(60),
    qty: z.coerce.number().int().min(1).max(99)
  })).max(50).optional().default([]),
  website: z.string().max(200).optional().default(''),   // honeypot
  promoCode: z.string().max(40).optional().default(''),
  utm_source: z.string().max(200).optional().default(''),
  utm_medium: z.string().max(200).optional().default(''),
  utm_campaign: z.string().max(200).optional().default(''),
  utm_content: z.string().max(200).optional().default(''),
  utm_term: z.string().max(200).optional().default(''),
  page_url: z.string().max(500).optional().default('')
}).strip();

app.post('/api/order', async function (req, res) {
  const parsed = orderSchema.safeParse(req.body || {});
  if (!parsed.success) {
    return res.status(400).json({ ok: false, error: 'Проверьте корректность полей' });
  }
  const b = parsed.data;

  /* honeypot */
  if (String(b.website || '').trim() !== '') {
    return res.status(400).json({ ok: false, error: 'Заявка отклонена' });
  }

  /* rate limit */
  const ip = clientIp(req);
  if (!orderLimit(ip)) {
    return res.status(429).json({ ok: false, error: 'Слишком много заявок. Попробуйте через несколько минут.' });
  }

  const phone = String(b.phone || '').trim();
  if (!isValidPhone(phone)) {
    return res.status(400).json({ ok: false, error: 'Некорректный номер телефона' });
  }

  /* состав корзины — цены берём с сервера */
  const items = [];
  let total = 0;
  (b.items || []).forEach(function (it) {
    const m = menu.byId(it.id);
    if (!m) return;
    const qty = Math.min(Math.max(parseInt(it.qty, 10) || 0, 1), 99);
    const sum = m.price * qty;
    items.push({ id: m.id, name: m.name, price: m.price, qty: qty, sum: sum });
    total += sum;
  });

  /* Промокод: скидку считает сервер. */
  const subtotal = total;
  let discount = 0;
  let promoCode = '';
  if (b.promoCode) {
    const pr = promo.validate(b.promoCode, subtotal);
    if (pr.ok) { discount = pr.discount; promoCode = pr.code; }
  }
  total = subtotal - discount;

  const payment = b.payment === 'online' ? 'online' : 'cash';
  if (payment === 'online') {
    if (!yookassa.isConfigured()) return res.status(400).json({ ok: false, error: 'Онлайн-оплата не настроена' });
    if (total <= 0) return res.status(400).json({ ok: false, error: 'Для онлайн-оплаты добавьте блюда в корзину' });
  }

  const trackToken = crypto.randomBytes(8).toString('hex');
  const order = store.add({
    name: b.name.trim().slice(0, 120),
    phone: phone.slice(0, 40),
    comment: b.comment.trim().slice(0, 2000),
    items: items,
    total: total,
    subtotal: subtotal,
    discount: discount,
    promoCode: promoCode,
    payment: payment,
    paymentStatus: payment === 'online' ? 'pending' : 'not_required',
    track: 'accepted',
    trackToken: trackToken,
    utm: {
      source: b.utm_source, medium: b.utm_medium, campaign: b.utm_campaign,
      content: b.utm_content, term: b.utm_term
    },
    pageUrl: b.page_url,
    ip: ip,
    userAgent: String(req.headers['user-agent'] || '').slice(0, 300)
  });

  console.log('🌯  Новый заказ #' + order.id + ': ' + (order.name || '—') + ' / ' + order.phone +
              ' · ' + total + ' ₽ · ' + (payment === 'online' ? 'онлайн' : 'при получении'));
  notifyOrderChanged(order);
  if (promoCode) promo.incrementUsage(promoCode);

  if (payment === 'online') {
    try {
      const base = (process.env.PUBLIC_URL || (req.protocol + '://' + req.get('host'))).replace(/\/+$/, '');
      const p = await yookassa.createPayment({
        amountValue: total.toFixed(2),
        description: 'Заказ #' + order.id + ' — ЛавашОК',
        returnUrl: base + '/payment-return?order=' + order.id,
        metadata: { orderId: String(order.id) }
      });
      store.update(order.id, { paymentId: p.id, paymentStatus: p.status || 'pending' });
      const url = p.confirmation && p.confirmation.confirmation_url;
      if (!url) throw new Error('Нет ссылки на оплату');
      return res.json({ ok: true, id: order.id, paymentUrl: url, track: trackToken });
    } catch (e) {
      console.error('YooKassa:', e.message);
      store.update(order.id, { paymentStatus: 'error' });
      return res.status(502).json({ ok: false, error: 'Не удалось создать онлайн-платёж. Попробуйте оплату при получении.' });
    }
  }

  res.json({ ok: true, id: order.id, track: trackToken });
});

app.get('/payment-return', function (req, res) {
  res.sendFile(path.join(__dirname, 'payment-return.html'));
});

/* Публичный трекинг заказа по токену (без персональных данных). */
app.get('/track', function (req, res) {
  res.sendFile(path.join(__dirname, 'track.html'));
});
app.get('/api/track', function (req, res) {
  const t = String(req.query.t || '');
  if (!t) return res.status(400).json({ ok: false, error: 'Нет кода заказа' });
  const order = store.list().find(function (o) { return o.trackToken === t; });
  if (!order) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  res.json({
    ok: true,
    id: order.id,
    track: order.track || 'accepted',
    total: order.total,
    itemsCount: (order.items || []).reduce(function (s, i) { return s + (i.qty || 0); }, 0),
    createdAt: order.createdAt,
    payment: order.payment,
    yandexTrackUrl: order.yandexTrackUrl || ''
  });
});

/* Поиск заказа клиентом по номеру + телефону (телефон в теле, не в URL). */
app.post('/api/track-lookup', function (req, res) {
  const id = String((req.body && req.body.id) || '').replace(/\D/g, '');
  const phone = String((req.body && req.body.phone) || '').replace(/\D/g, '');
  if (!id || phone.length < 5) {
    return res.status(400).json({ ok: false, error: 'Укажите номер заказа и телефон' });
  }
  const order = store.getById(id);
  const orderPhone = order ? String(order.phone || '').replace(/\D/g, '') : '';
  if (!order || !orderPhone || orderPhone.slice(-10) !== phone.slice(-10)) {
    return res.status(404).json({ ok: false, error: 'Заказ не найден. Проверьте номер и телефон.' });
  }
  res.json({ ok: true, token: order.trackToken });
});

app.get('/api/payment-status', async function (req, res) {
  const order = store.getById(req.query.order);
  if (!order) return res.status(404).json({ ok: false, error: 'Заказ не найден' });

  if (order.paymentId && yookassa.isConfigured() &&
      order.paymentStatus !== 'succeeded' && order.paymentStatus !== 'canceled') {
    try {
      const p = await yookassa.getPayment(order.paymentId);
      if (p && p.status) store.update(order.id, { paymentStatus: p.status });
      return res.json({ ok: true, status: p.status, paid: p.paid === true, total: order.total });
    } catch (e) {
      return res.json({ ok: true, status: order.paymentStatus, total: order.total });
    }
  }
  res.json({ ok: true, status: order.paymentStatus, total: order.total });
});

app.post('/api/yookassa-webhook', function (req, res) {
  /* Проверяем источник: вебхук должен приходить с IP ЮKassa.
     Отключить (например, для теста) можно WEBHOOK_VERIFY=off. */
  if (process.env.WEBHOOK_VERIFY !== 'off' && yookassa.isConfigured()) {
    if (!ipAllowed(clientIp(req), YOOKASSA_IPS)) {
      console.warn('Webhook отклонён: чужой IP', clientIp(req));
      return res.status(403).json({ ok: false });
    }
  }
  const obj = req.body && req.body.object;
  if (obj && obj.metadata && obj.metadata.orderId) {
    store.update(obj.metadata.orderId, { paymentStatus: obj.status });
    console.log('ЮKassa webhook: заказ #' + obj.metadata.orderId + ' → ' + obj.status);
  }
  res.json({ ok: true });
});

/* ── Админка (сессии) ────────────────────────────────────── */
app.get('/admin/login', function (req, res) {
  if (req.session && req.session.admin) return res.redirect('/admin');
  res.sendFile(path.join(__dirname, 'admin-login.html'));
});

app.post('/admin/login', function (req, res) {
  const ip = clientIp(req);
  const wait = loginBlockedSec(ip);
  if (wait) {
    return res.redirect('/admin/login?locked=' + wait);
  }
  const user = String((req.body && req.body.username) || '');
  const pass = String((req.body && req.body.password) || '');
  if (user === ADMIN_USER && bcrypt.compareSync(pass, ADMIN_PASS_HASH)) {
    loginReset(ip);
    /* регенерируем сессию при входе — защита от session fixation */
    return req.session.regenerate(function (err) {
      if (err) return res.redirect('/admin/login?error=1');
      req.session.admin = true;
      res.redirect('/admin');
    });
  }
  loginFail(ip);
  res.redirect('/admin/login?error=1');
});

app.post('/admin/logout', requireAdmin, function (req, res) {
  req.session.destroy(function () { res.redirect('/admin/login'); });
});

app.get('/admin', requireAdmin, function (req, res) {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

/* Кухонный экран (KDS) — под админ-сессией. */
app.get('/kitchen', requireAdmin, function (req, res) {
  res.sendFile(path.join(__dirname, 'kitchen.html'));
});

app.get('/api/orders', requireAdmin, function (req, res) {
  res.json({ ok: true, orders: store.list(), stats: store.stats(), insecure: USING_DEFAULT_PASS });
});

app.post('/api/orders/:id/status', requireAdmin, function (req, res) {
  const allowed = ['new', 'called', 'done', 'canceled'];
  const status = String((req.body && req.body.status) || '');
  if (allowed.indexOf(status) === -1) {
    return res.status(400).json({ ok: false, error: 'Недопустимый статус' });
  }
  const updated = store.updateStatus(req.params.id, status);
  if (!updated) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  notifyOrderChanged(updated);
  res.json({ ok: true, order: updated });
});

/* Заметка оператора к заказу. */
app.post('/api/orders/:id/note', requireAdmin, function (req, res) {
  const notes = String((req.body && req.body.notes) || '').slice(0, 2000);
  const updated = store.update(req.params.id, { notes: notes });
  if (!updated) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  notifyOrderChanged(updated);
  res.json({ ok: true, order: updated });
});

/* Статус доставки (видит клиент в трекинге). */
app.post('/api/orders/:id/track', requireAdmin, function (req, res) {
  const stage = String((req.body && req.body.track) || '');
  if (TRACK_STAGES.indexOf(stage) === -1) {
    return res.status(400).json({ ok: false, error: 'Недопустимый статус доставки' });
  }
  const patch = { track: stage };
  /* Синхронизируем внутренний статус (для статистики), чтобы оператору
     достаточно было вести только статус доставки. */
  if (stage === 'delivered') patch.status = 'done';
  else if (stage === 'canceled') patch.status = 'canceled';
  const updated = store.update(req.params.id, patch);
  if (!updated) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  notifyOrderChanged(updated);
  res.json({ ok: true, order: updated });
});

/* Редактирование заказа: данные клиента + состав (сумма пересчитывается по меню). */
app.post('/api/orders/:id/edit', requireAdmin, function (req, res) {
  const order = store.getById(req.params.id);
  if (!order) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  const b = req.body || {};

  const rawItems = Array.isArray(b.items) ? b.items : (order.items || []);
  const items = [];
  let total = 0;
  rawItems.forEach(function (it) {
    const m = menu.byId(it && it.id);
    if (!m) return;
    const qty = Math.min(Math.max(parseInt(it && it.qty, 10) || 0, 1), 99);
    items.push({ id: m.id, name: m.name, price: m.price, qty: qty, sum: m.price * qty });
    total += m.price * qty;
  });

  const patch = { items: items, total: total };
  if (typeof b.name === 'string') patch.name = b.name.trim().slice(0, 120);
  if (typeof b.phone === 'string') patch.phone = b.phone.trim().slice(0, 40);
  if (typeof b.comment === 'string') patch.comment = b.comment.trim().slice(0, 2000);

  const updated = store.update(order.id, patch);
  notifyOrderChanged(updated);
  res.json({ ok: true, order: updated });
});

/* Доставка Яндекс: создать заявку / обновить статус / вставить ссылку вручную. */
app.post('/api/orders/:id/yandex', requireAdmin, async function (req, res) {
  const order = store.getById(req.params.id);
  if (!order) return res.status(404).json({ ok: false, error: 'Заказ не найден' });
  const action = String((req.body && req.body.action) || '');

  if (action === 'link') {
    const url = String((req.body && req.body.url) || '').slice(0, 500);
    const updatedLink = store.update(order.id, { yandexTrackUrl: url });
    notifyOrderChanged(updatedLink);
    return res.json({ ok: true, order: updatedLink });
  }

  if (!yandex.isConfigured()) {
    return res.status(400).json({ ok: false, error: 'API Яндекс.Доставки не настроен (нет YANDEX_DELIVERY_TOKEN)' });
  }

  try {
    if (action === 'create') {
      const claim = await yandex.createClaim(order);
      const updated = store.update(order.id, {
        yandexClaimId: claim.id || '',
        yandexStatus: claim.status || 'new',
        yandexTrackUrl: yandex.extractTrackUrl(claim),
        track: yandex.mapStatus(claim.status)
      });
      notifyOrderChanged(updated);
      return res.json({ ok: true, order: updated });
    }
    if (action === 'refresh') {
      if (!order.yandexClaimId) return res.status(400).json({ ok: false, error: 'У заказа нет заявки Яндекс' });
      const info = await yandex.getInfo(order.yandexClaimId);
      const updated = store.update(order.id, {
        yandexStatus: info.status || order.yandexStatus,
        yandexTrackUrl: yandex.extractTrackUrl(info) || order.yandexTrackUrl || '',
        track: yandex.mapStatus(info.status)
      });
      notifyOrderChanged(updated);
      return res.json({ ok: true, order: updated });
    }
    return res.status(400).json({ ok: false, error: 'Неизвестное действие' });
  } catch (e) {
    console.error('Yandex delivery:', e.message);
    return res.status(502).json({ ok: false, error: e.message || 'Ошибка Яндекс.Доставки' });
  }
});

/* Загрузка фото блюда из админки. */
app.post('/api/admin/upload', requireAdmin, function (req, res) {
  upload.single('photo')(req, res, function (err) {
    if (err) return res.status(400).json({ ok: false, error: 'Не удалось загрузить файл (макс. 4 МБ, только изображения)' });
    if (!req.file) return res.status(400).json({ ok: false, error: 'Файл не получен' });
    res.json({ ok: true, url: '/uploads/' + req.file.filename });
  });
});

/* ── Меню: чтение и сохранение из админки ────────────────── */
const menuItemSchema = z.object({
  id: z.string().max(60).optional(),
  name: z.string().min(1).max(120),
  price: z.coerce.number().min(0).max(100000),
  category: z.string().max(40).optional().default('other'),
  emoji: z.string().max(12).optional().default('🌯'),
  weight: z.string().max(40).optional().default(''),
  spicy: z.string().max(40).optional().default(''),
  hit: z.string().max(40).optional().default(''),
  desc: z.string().max(500).optional().default(''),
  image: z.string().max(300).optional().default(''),
  available: z.boolean().optional().default(true)
}).strip();

app.get('/api/admin/menu', requireAdmin, function (req, res) {
  res.json({ ok: true, items: menu.all(), categories: menu.CATEGORIES });
});

app.put('/api/admin/menu', requireAdmin, function (req, res) {
  const parsed = z.object({ items: z.array(menuItemSchema).max(100) }).safeParse(req.body || {});
  if (!parsed.success) return res.status(400).json({ ok: false, error: 'Некорректные данные меню' });
  const seen = {};
  const items = parsed.data.items.map(function (it) {
    let id = (it.id && it.id.trim()) ? it.id.trim()
      : ('item-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6));
    while (seen[id]) id = id + Math.random().toString(36).slice(2, 4);
    seen[id] = true;
    return {
      id: id,
      name: it.name.trim(),
      price: Math.round(it.price),
      category: (it.category || 'other').trim(),
      emoji: it.emoji || '🌯',
      weight: it.weight || '',
      spicy: it.spicy || '',
      hit: it.hit || '',
      desc: it.desc || '',
      image: it.image || '',
      available: it.available !== false
    };
  });
  res.json({ ok: true, items: menu.saveAll(items) });
});

/* Стоп-лист: быстро включить/выключить доступность блюда (с кухни). */
app.post('/api/admin/menu/:id/available', requireAdmin, function (req, res) {
  const items = menu.all();
  const it = items.find(function (x) { return x.id === req.params.id; });
  if (!it) return res.status(404).json({ ok: false, error: 'Блюдо не найдено' });
  it.available = !!(req.body && req.body.available);
  menu.saveAll(items);
  res.json({ ok: true, item: it });
});

/* ── Настройки заведения ─────────────────────────────────── */
const settingsSchema = z.object({
  brand: z.string().max(60).optional(),
  phone: z.string().max(40).optional(),
  address: z.string().max(200).optional(),
  hours: z.string().max(120).optional(),
  whatsapp: z.string().max(40).optional(),
  telegram: z.string().max(60).optional(),
  freeDeliveryFrom: z.coerce.number().min(0).max(100000).optional(),
  minOrder: z.coerce.number().min(0).max(100000).optional(),
  promoBanner: z.string().max(200).optional()
}).strip();

app.get('/api/admin/settings', requireAdmin, function (req, res) {
  res.json({ ok: true, settings: settings.get() });
});
app.put('/api/admin/settings', requireAdmin, function (req, res) {
  const parsed = settingsSchema.safeParse(req.body || {});
  if (!parsed.success) return res.status(400).json({ ok: false, error: 'Некорректные настройки' });
  res.json({ ok: true, settings: settings.save(parsed.data) });
});

/* ── Промокоды (акции) ───────────────────────────────────── */
const promoSchema = z.object({
  code: z.string().min(1).max(40),
  type: z.enum(['percent', 'fixed']).optional().default('percent'),
  value: z.coerce.number().min(0).max(100000),
  minOrder: z.coerce.number().min(0).max(1000000).optional().default(0),
  maxUses: z.coerce.number().min(0).max(1000000).optional().default(0),
  uses: z.coerce.number().min(0).optional().default(0),
  expires: z.string().max(20).optional().default(''),
  active: z.boolean().optional().default(true),
  label: z.string().max(120).optional().default('')
}).strip();

app.get('/api/admin/promos', requireAdmin, function (req, res) {
  res.json({ ok: true, promos: promo.all() });
});
app.put('/api/admin/promos', requireAdmin, function (req, res) {
  const parsed = z.object({ promos: z.array(promoSchema).max(200) }).safeParse(req.body || {});
  if (!parsed.success) return res.status(400).json({ ok: false, error: 'Некорректные промокоды' });
  const items = parsed.data.promos.map(function (p) {
    return {
      code: String(p.code).trim().toUpperCase(),
      type: p.type, value: Math.round(p.value),
      minOrder: Math.round(p.minOrder), maxUses: Math.round(p.maxUses), uses: Math.round(p.uses),
      expires: p.expires || '', active: p.active !== false, label: p.label || ''
    };
  });
  res.json({ ok: true, promos: promo.saveAll(items) });
});

app.get('/health', function (req, res) {
  res.json({ ok: true, uptime: process.uptime(), store: store.driver });
});

app.use(function (req, res) {
  res.status(404).send('Не найдено');
});

const server = app.listen(PORT, function () {
  console.log('');
  console.log('  🌯  ЛавашОК запущен!');
  console.log('  ─────────────────────────────────────────────');
  console.log('  Сайт:    http://localhost:' + PORT);
  console.log('  Админка: http://localhost:' + PORT + '/admin');
  console.log('  Вход:    ' + ADMIN_USER + (process.env.ADMIN_PASS_HASH ? '  (пароль из ADMIN_PASS_HASH)' : '  / пароль: ' + (process.env.ADMIN_PASS || 'lavashok')));
  console.log('  Хранилище: ' + store.driver.toUpperCase());
  console.log('  Онлайн-оплата ЮKassa: ' + (yookassa.isConfigured() ? 'включена' : 'выключена (нет ключей)'));
  if (!process.env.SESSION_SECRET) {
    console.log('  ⚠  SESSION_SECRET не задан — сессии сбросятся при перезапуске (для продакшена задайте).');
  }
  if (USING_DEFAULT_PASS) {
    console.log('  ⚠  Используется ПАРОЛЬ ПО УМОЛЧАНИЮ (lavashok). Смените: npm run hash "новый-пароль" → ADMIN_PASS_HASH.');
  }
  console.log('  ─────────────────────────────────────────────');
  console.log('');
});

/* Понятное сообщение, если порт занят (сервер уже запущен в другом окне). */
server.on('error', function (err) {
  if (err && err.code === 'EADDRINUSE') {
    console.error('');
    console.error('  ⚠  Порт ' + PORT + ' уже занят — скорее всего, ЛавашОК уже запущен в другом окне.');
    console.error('     Закройте то окно, либо запустите на другом порту:');
    console.error('     PowerShell:  $env:PORT="3001"; npm start   →  http://localhost:3001');
    console.error('     Освободить порт 3000:  Get-Process -Id (Get-NetTCPConnection -LocalPort 3000).OwningProcess | Stop-Process -Force');
    console.error('');
    process.exit(1);
  }
  throw err;
});

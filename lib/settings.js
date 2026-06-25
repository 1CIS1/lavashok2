/* ============================================================
   Настройки заведения (data/settings.json) — редактируются из админки.
   Сайт берёт телефон/адрес/часы и т.д. из /api/settings.
   ============================================================ */
'use strict';

const fs = require('fs');
const path = require('path');

const DATA_DIR = require('./paths').DATA_DIR;
const FILE = path.join(DATA_DIR, 'settings.json');

const DEFAULTS = {
  brand: 'ЛавашОК',
  phone: '+7 (495) 120-45-67',
  address: 'г. Москва, ул. Арбат, д. 24',
  hours: 'Ежедневно с 10:00 до 23:00',
  whatsapp: '74951204567',
  telegram: 'lavashok',
  freeDeliveryFrom: 500,
  minOrder: 0,
  promoBanner: ''
};

function ensure() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, JSON.stringify(DEFAULTS, null, 2), 'utf8');
}

function get() {
  ensure();
  try {
    const raw = fs.readFileSync(FILE, 'utf8').trim();
    const obj = raw ? JSON.parse(raw) : {};
    return Object.assign({}, DEFAULTS, obj);
  } catch (e) {
    console.error('settings: не удалось прочитать settings.json —', e.message);
    return Object.assign({}, DEFAULTS);
  }
}

function save(patch) {
  const next = Object.assign({}, get(), patch || {});
  ensure();
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2), 'utf8');
  fs.renameSync(tmp, FILE);
  return next;
}

module.exports = { get, save, DEFAULTS };

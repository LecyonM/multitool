// Essais de la langue de l'interface (français / anglais) hors de l'application : `npm run test:ui`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

/** Élément factice : juste ce que `apply()` lit et écrit. */
function fakeElement(attrs = {}) {
  const el = {
    textContent: 'fr',
    attrs: { ...attrs },
    dataset: {},
    setAttribute(name, value) {
      el.attrs[name] = value;
    },
    getAttribute: (name) => el.attrs[name],
  };
  for (const [name, value] of Object.entries(attrs)) if (name === 'data-en') el.dataset.en = value;
  return el;
}

function launch({ saved = null, elements = {}, invoke = null } = {}) {
  const calls = { reloaded: 0, invoked: [], stored: {} };
  globalThis.localStorage = {
    getItem: (k) => (k === 'multitool.lang' ? saved : null),
    setItem: (k, v) => {
      calls.stored[k] = v;
    },
  };
  globalThis.document = {
    documentElement: { lang: '' },
    readyState: 'complete',
    addEventListener() {},
    querySelectorAll: (selector) => elements[selector] || [],
  };
  globalThis.window = {
    location: {
      reload() {
        calls.reloaded += 1;
      },
    },
    __TAURI__: invoke ? { core: { invoke: async (...args) => calls.invoked.push(args) } } : undefined,
  };
  const path = require.resolve('../js/i18n.js');
  delete require.cache[path];
  require(path);
  return { i18n: globalThis.window.MultitoolI18n, calls };
}

test('français par défaut, et pour toute valeur inconnue', () => {
  for (const saved of [null, 'de', '', 'EN']) {
    const { i18n } = launch({ saved });
    assert.equal(i18n.lang, 'fr', String(saved));
    assert.equal(i18n.isEn, false);
    assert.equal(i18n.locale, 'fr-FR');
    assert.equal(i18n.t('Exécuter', 'Run'), 'Exécuter');
    assert.equal(globalThis.document.documentElement.lang, 'fr');
  }
});

test('anglais mémorisé : textes, locale et attribut lang de la page', () => {
  const { i18n } = launch({ saved: 'en' });
  assert.equal(i18n.lang, 'en');
  assert.equal(i18n.isEn, true);
  assert.equal(i18n.locale, 'en-US');
  assert.equal(i18n.t('Exécuter', 'Run'), 'Run');
  assert.equal(globalThis.document.documentElement.lang, 'en');
  assert.equal(i18n.plural(1, 'file', 'files'), '1 file');
  assert.equal(i18n.plural(3, 'file', 'files'), '3 files');
});

test('la page statique est traduite par les attributs data-en (anglais seulement)', () => {
  const button = fakeElement({ 'data-en': 'Run' });
  const titled = fakeElement({ 'data-en-title': 'Help', title: 'Aide' });
  const elements = { '[data-en]': [button], '[data-en-title]': [titled] };
  launch({ saved: 'en', elements });
  assert.equal(button.textContent, 'Run');
  assert.equal(titled.attrs.title, 'Help');

  const french = fakeElement({ 'data-en': 'Run' });
  launch({ saved: 'fr', elements: { '[data-en]': [french] } });
  assert.equal(french.textContent, 'fr', 'le français reste tel quel');
});

test('changer de langue : mémorise, prévient le moteur puis recharge la page', async () => {
  const { i18n, calls } = launch({ saved: null, invoke: true });
  await i18n.set('en');
  assert.equal(calls.stored['multitool.lang'], 'en');
  assert.deepEqual(calls.invoked, [['set_language', { code: 'en' }]]);
  assert.equal(calls.reloaded, 1);
});

test('une langue inconnue ou identique ne fait rien', async () => {
  const { i18n, calls } = launch({ saved: 'en', invoke: true });
  await i18n.set('en');
  await i18n.set('de');
  assert.equal(calls.reloaded, 0);
  assert.deepEqual(calls.invoked, []);
});

test('hors de l’application (aperçu), le changement de langue recharge quand même', async () => {
  const { i18n, calls } = launch({ saved: null, invoke: false });
  await i18n.set('en');
  assert.equal(calls.reloaded, 1);
});

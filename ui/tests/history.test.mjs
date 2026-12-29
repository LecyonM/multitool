// Essais de l'historique (modes en clair, chiffré, désactivé) hors de l'application : `npm run test:ui`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

/** Stockage local factice, avec un « quota » réglable pour essayer le manque de place. */
function fakeStorage() {
  const data = new Map();
  const storage = {
    quota: Infinity,
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem(k, v) {
      const used = [...data].reduce((n, [key, value]) => n + (key === k ? 0 : key.length + value.length), 0);
      if (used + k.length + String(v).length > storage.quota) throw new Error('QuotaExceededError');
      data.set(k, String(v));
    },
    removeItem: (k) => void data.delete(k),
    key: (i) => [...data.keys()][i] ?? null,
    get length() {
      return data.size;
    },
    data,
  };
  return storage;
}

/** Charge une instance neuve du module sur ce stockage (comme un nouveau lancement de l'application). */
function launch(storage, { crypto = webcrypto } = {}) {
  globalThis.localStorage = storage;
  globalThis.document = { documentElement: { lang: '' }, readyState: 'complete', addEventListener() {}, querySelectorAll: () => [] };
  globalThis.window = { crypto, location: { reload() {} } };
  for (const file of ['../js/i18n.js', '../js/history.js']) {
    const path = require.resolve(file);
    delete require.cache[path];
    require(path);
  }
  return globalThis.window.MultitoolHistory;
}

const entry = (name, output = { text: 'résultat secret 192.168.1.10' }) => ({ name, params: [['hôte', 'a']], at: new Date('2026-12-25T10:00:00Z'), output });
/** Attend la fin réelle des écritures chiffrées (redemander le mode en cours ne change rien, mais attend leur file). */
const settle = (history) => history.setMode(history.status().mode);

test('en clair (par défaut) : les relevés survivent à un nouveau lancement, cinq par outil', () => {
  const storage = fakeStorage();
  let history = launch(storage);
  assert.equal(history.status().mode, 'plain');
  for (let i = 0; i < 7; i += 1) history.save('ping', entry(`n°${i}`));
  history = launch(storage);
  const list = history.load('ping');
  assert.equal(list.length, 5);
  assert.equal(list[0].name, 'n°6');
  assert.ok(list.every((e) => e.restored && e.at instanceof Date));
  assert.match(storage.getItem('multitool.hist.ping'), /192\.168\.1\.10/, 'en clair dans le stockage');
});

test('un relevé trop gros n\'est pas conservé', () => {
  const history = launch(fakeStorage());
  assert.equal(history.save('capture', entry('gros', { text: 'x'.repeat(260000) })), false);
  assert.equal(history.load('capture').length, 0);
});

test('mode chiffré : rien de lisible dans le stockage, relevés retrouvés avec le bon mot de passe', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  history.save('ping', entry('avant'));
  await history.setMode('encrypted', 'mot de passe solide');
  assert.deepEqual({ ...history.status() }, { mode: 'encrypted', locked: false, canEncrypt: true, minPassword: 8 });
  history.save('dns', entry('après'));
  await settle(history);
  for (const [name, value] of storage.data) assert.doesNotMatch(value, /192\.168|secret|avant|après/, `${name} contient du texte lisible`);
  assert.match(storage.getItem('multitool.hist.ping'), /^enc1:/);
  assert.equal(storage.getItem('multitool.histmode'), 'encrypted');

  history = launch(storage); // nouveau lancement : verrouillé
  assert.equal(history.status().locked, true);
  assert.equal(history.load('ping').length, 0, 'rien de lisible tant que c\'est verrouillé');
  assert.equal(history.save('ping', entry('perdu')), false, 'rien n\'est écrit tant que c\'est verrouillé');
  await assert.rejects(history.unlock('mauvais mot de passe'), /wrong-password/);
  assert.equal(history.status().locked, true);
  await history.unlock('mot de passe solide');
  assert.equal(history.status().locked, false);
  assert.equal(history.load('ping')[0].name, 'avant');
  assert.equal(history.load('dns')[0].name, 'après');
  assert.equal(history.load('dns')[0].output.text, 'résultat secret 192.168.1.10');
});

test('mot de passe trop court refusé, sans rien changer', async () => {
  const storage = fakeStorage();
  const history = launch(storage);
  history.save('ping', entry('un'));
  await assert.rejects(history.setMode('encrypted', 'court'), /short-password/);
  assert.equal(history.status().mode, 'plain');
  assert.match(storage.getItem('multitool.hist.ping'), /"un"/);
});

test('un texte chiffré glissé dans un autre outil n\'est pas accepté', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('ping'));
  history.save('dns', entry('dns'));
  await settle(history);
  storage.setItem('multitool.hist.dns', storage.getItem('multitool.hist.ping'));
  history = launch(storage);
  await history.unlock('mot de passe solide');
  assert.equal(history.load('dns').length, 0, 'lié à son outil');
  assert.equal(history.load('ping')[0].name, 'ping');
});

test('un relevé chiffré altéré est ignoré, les autres restent lisibles', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('ping'));
  history.save('dns', entry('dns'));
  await settle(history);
  const packed = storage.getItem('multitool.hist.dns');
  storage.setItem('multitool.hist.dns', packed.slice(0, -6) + (packed.endsWith('AAAAAA') ? 'BBBBBB' : 'AAAAAA'));
  history = launch(storage);
  await history.unlock('mot de passe solide');
  assert.equal(history.load('dns').length, 0);
  assert.equal(history.load('ping').length, 1);
});

test('changer de mot de passe : l\'ancien ne marche plus, les relevés suivent', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'premier mot de passe');
  history.save('ping', entry('garde-moi'));
  await settle(history);
  await assert.rejects(history.changePassword('faux mot de passe', 'second mot de passe'), /wrong-password/);
  await assert.rejects(history.changePassword('premier mot de passe', 'court'), /short-password/);
  await history.changePassword('premier mot de passe', 'second mot de passe');
  history = launch(storage);
  await assert.rejects(history.unlock('premier mot de passe'), /wrong-password/);
  await history.unlock('second mot de passe');
  assert.equal(history.load('ping')[0].name, 'garde-moi');
});

test('retour au mode en clair : relevés réécrits lisibles, plus de trace du chiffrement', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('revenu'));
  await settle(history);
  await history.setMode('plain');
  assert.equal(storage.getItem('multitool.histcrypto'), null);
  history = launch(storage);
  assert.equal(history.status().mode, 'plain');
  assert.equal(history.load('ping')[0].name, 'revenu');
});

test('on ne peut pas quitter le mode chiffré sans mot de passe', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('secret'));
  await settle(history);
  history = launch(storage);
  await assert.rejects(history.setMode('plain'), /locked/);
  await assert.rejects(history.setMode('off'), /locked/);
  assert.equal(history.status().mode, 'encrypted');
  assert.match(storage.getItem('multitool.hist.ping'), /^enc1:/, 'les données chiffrées sont intactes');
});

test('mot de passe oublié : « effacer » supprime les relevés chiffrés et rend un historique utilisable', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('perdu'));
  await settle(history);
  history = launch(storage);
  assert.equal(history.status().locked, true);
  await history.clear();
  assert.deepEqual([...storage.data.keys()].filter((k) => k.startsWith('multitool.hist.') || k === 'multitool.histcrypto'), []);
  assert.equal(history.status().mode, 'plain');
  assert.equal(history.status().locked, false);
  assert.equal(history.save('ping', entry('neuf')), true);
  assert.equal(history.load('ping')[0].name, 'neuf');
});

test('« effacer » en mode chiffré déverrouillé garde le mode et le mot de passe', async () => {
  const storage = fakeStorage();
  const history = launch(storage);
  await history.setMode('encrypted', 'mot de passe solide');
  history.save('ping', entry('à effacer'));
  await settle(history);
  await history.clear();
  assert.equal(history.load('ping').length, 0);
  assert.equal(history.status().mode, 'encrypted');
  assert.equal(history.status().locked, false);
  assert.equal(history.save('ping', entry('après')), true);
});

test('mode « off » : rien n\'est écrit et les relevés conservés sont effacés', async () => {
  const storage = fakeStorage();
  let history = launch(storage);
  history.save('ping', entry('avant'));
  await history.setMode('off');
  assert.equal(storage.getItem('multitool.hist.ping'), null);
  assert.equal(history.save('ping', entry('jamais')), false);
  assert.equal(history.load('ping').length, 0);
  history = launch(storage);
  assert.equal(history.status().mode, 'off');
  assert.equal(history.save('dns', entry('non')), false);
  await history.setMode('plain');
  assert.equal(history.save('dns', entry('oui')), true);
});

test('un identifiant d\'outil appelé « mode » ou « crypto » ne se confond pas avec les réglages', async () => {
  const storage = fakeStorage();
  const history = launch(storage);
  history.save('mode', entry('un outil nommé mode'));
  history.save('crypto', entry('un outil nommé crypto'));
  assert.equal(history.status().mode, 'plain');
  await history.setMode('encrypted', 'mot de passe solide');
  await settle(history);
  assert.equal(history.load('mode')[0].name, 'un outil nommé mode');
  assert.equal(history.load('crypto')[0].name, 'un outil nommé crypto');
});

test('manque de place : les relevés les plus anciens sont abandonnés, en clair comme chiffrés', async () => {
  const big = (name) => entry(name, { text: 'y'.repeat(20000) });
  for (const encrypted of [false, true]) {
    const storage = fakeStorage();
    const history = launch(storage);
    if (encrypted) await history.setMode('encrypted', 'mot de passe solide');
    storage.quota = 70000;
    for (let i = 0; i < 5; i += 1) history.save('ping', big(`n°${i}`));
    await settle(history);
    const stored = encrypted ? null : JSON.parse(storage.getItem('multitool.hist.ping'));
    if (stored) {
      assert.ok(stored.length >= 1 && stored.length < 5, `${stored.length} relevés gardés`);
      assert.equal(stored[0].name, 'n°4');
    } else {
      assert.ok(storage.getItem('multitool.hist.ping').startsWith('enc1:'));
      const again = launch(storage);
      await again.unlock('mot de passe solide');
      const list = again.load('ping');
      assert.ok(list.length >= 1 && list.length < 5, `${list.length} relevés gardés`);
      assert.equal(list[0].name, 'n°4');
    }
  }
});

test('sans WebCrypto : le chiffrement est signalé indisponible et refusé, le reste marche', async () => {
  const history = launch(fakeStorage(), { crypto: null });
  assert.equal(history.status().canEncrypt, false);
  await assert.rejects(history.setMode('encrypted', 'mot de passe solide'), /unsupported/);
  assert.equal(history.save('ping', entry('ok')), true);
});

test('un stockage illisible ne fait pas planter le module', () => {
  const broken = {
    getItem() {
      throw new Error('SecurityError');
    },
    setItem() {
      throw new Error('SecurityError');
    },
    removeItem() {
      throw new Error('SecurityError');
    },
    key() {
      throw new Error('SecurityError');
    },
    length: 1,
  };
  const history = launch(broken);
  assert.equal(history.load('ping').length, 0);
  assert.doesNotThrow(() => history.save('ping', entry('x')));
});

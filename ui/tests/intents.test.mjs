// Essais de la recherche par intention hors de l'application : `npm run test:ui`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
globalThis.window = {};
require('../js/intents.js');
const { WORDS, split, match } = globalThis.window.MultitoolIntents;

const tool = (id, name, description = '', category = 'Network') => ({ id, name, description, category });
const TOOLS = [
  tool('connection_info', 'Informations sur ma connexion', 'Adresse IP, passerelle, DNS'),
  tool('wifi_analyzer', 'Analyseur Wi-Fi', 'Réseaux autour de vous, canaux'),
  tool('network_scanner', 'Scanner de réseau', 'Trouve les appareils du réseau local'),
  tool('disk_usage', "Analyseur d'espace disque", 'Montre ce qui occupe la place', 'Files'),
  tool('temp_cleaner', 'Nettoyeur de fichiers temporaires', '', 'System'),
  tool('pwned_password', 'Mot de passe compromis ?', '', 'Security'),
  tool('mac_vendor', "Fabricant d'une adresse MAC"),
];
const ids = (query, options) => match(TOOLS, query, options).map((u) => u.id);

test('chaque mot-clé vise un outil qui existe', () => {
  const known = new Set(readdirSync(new URL('../help/', import.meta.url)).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)));
  assert.deepEqual(Object.keys(WORDS).filter((id) => !known.has(id)), []);
});

test('une phrase naturelle trouve le bon outil', () => {
  assert.equal(ids('mon wifi')[0], 'wifi_analyzer');
  assert.ok(ids('mon wifi').includes('connection_info'));
  assert.equal(ids('qui est connecté ?')[0], 'network_scanner');
  assert.equal(ids("c'est quoi mon adresse ip")[0], 'connection_info');
  assert.deepEqual(ids('disque plein').sort(), ['disk_usage', 'temp_cleaner']);
  assert.equal(ids('mot de passe')[0], 'pwned_password');
  assert.equal(ids('my wifi')[0], 'wifi_analyzer');
  assert.equal(ids('who is connected')[0], 'network_scanner');
});

test('accents, traits d’union et majuscules ne comptent pas', () => {
  for (const query of ['wifi', 'WI-FI', 'Wi‑Fi']) assert.equal(ids(query)[0], 'wifi_analyzer', query);
  assert.equal(ids('RESEAU local')[0], 'network_scanner');
});

test('un mot utile inconnu écarte les outils, un mot de liaison non', () => {
  assert.deepEqual(ids('wifi licorne'), []);
  assert.deepEqual(ids('   '), []);
  assert.deepEqual(split('le wifi de ma box'), ['wifi', 'box']);
  assert.deepEqual(split('la'), ['la'], 'seul, un mot court reste cherché');
  assert.equal(ids("d'une adresse")[0], 'mac_vendor', 'le nom exact, mots de liaison compris');
});

test('le nom exact passe devant, puis les outils déjà utilisés', () => {
  assert.equal(ids('scanner de réseau')[0], 'network_scanner');
  assert.equal(match([tool('a', 'Test un'), tool('b', 'Test deux')], 'test', { counts: { b: 3 } })[0].id, 'b');
});

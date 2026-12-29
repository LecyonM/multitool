// Essais des captures des aides hors de l'application : `npm run test:ui`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
globalThis.window = {};
require('../js/shot.js');
const { problem, allowed } = globalThis.window.MultitoolShot;

const HELP = new URL('../help/', import.meta.url);
const SHOTS = new URL('../help/shot/', import.meta.url);
const names = (folder) => readdirSync(folder).filter((f) => f.endsWith('.json')).sort();
const texts = (node) => (typeof node === 'string' ? node : node.slice(2).map(texts).join(' '));

test('chaque outil a sa capture, et aucune capture n’est orpheline', () => {
  assert.deepEqual(names(SHOTS), names(HELP));
});

test('les captures n’utilisent que ce qui est admis, et montrent le titre et le bouton de l’outil', () => {
  for (const name of names(SHOTS)) {
    const shot = JSON.parse(readFileSync(new URL(name, SHOTS), 'utf8'));
    assert.equal(problem(shot.page), null, name);
    for (const key of ['window', 'left', 'width', 'height']) assert.ok(Number.isInteger(shot[key]) && shot[key] > 0, `${name} : ${key}`);
    const page = JSON.stringify(shot.page);
    assert.ok(page.includes('panel-title') && page.includes('btn-primary'), name);
    assert.ok(texts(shot.page).trim().length > 80, `${name} : capture presque vide`);
  }
});

test('les captures ne contiennent rien de la machine qui les a fabriquées', () => {
  for (const name of names(SHOTS)) assert.doesNotMatch(readFileSync(new URL(name, SHOTS), 'utf8'), /claude|anthropic|\/root\b/i, name);
});

test('les captures restent légères', () => {
  const sizes = names(SHOTS).map((name) => statSync(new URL(name, SHOTS)).size);
  assert.ok(Math.max(...sizes) < 400_000, `la plus lourde : ${Math.max(...sizes)}`);
  assert.ok(sizes.reduce((a, b) => a + b, 0) < 3_000_000);
});

test('ce qui pourrait agir ou appeler l’extérieur est refusé', () => {
  for (const [name, value] of [['onclick', 'x()'], ['href', 'https://exemple.fr'], ['src', 'https://exemple.fr/a.png'], ['src', 'data:image/svg+xml;base64,AAAA'], ['srcdoc', 'x'], ['style', 'background:url(https://exemple.fr)'], ['fill', 'url("https://exemple.fr#a")']]) assert.equal(allowed(name, value), false, `${name}=${value}`);
  for (const [name, value] of [['class', 'btn'], ['style', 'width:40%'], ['src', 'data:image/jpeg;base64,AAAA'], ['clip-path', 'url(#cadre)'], ['data-current', 'true']]) assert.equal(allowed(name, value), true, `${name}=${value}`);
  assert.match(problem(['div', 0, ['script', 0, 'x']]), /balise script/);
  assert.match(problem(['div', { onload: 'x' }]), /attribut onload/);
  assert.match(problem(['iframe', 0]), /balise iframe/);
  assert.match(problem({ a: 1 }), /illisible/);
});

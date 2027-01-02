import assert from 'node:assert/strict';
import test, { afterEach } from 'node:test';
import app from '../static/app.js';

const row = { ip: '192.0.2.5', port: 443, process: 'fixture', score: 90, risk_factors: [] };

afterEach(() => {
  for (const key of ['document', 'window', 'alert', 'confirm']) delete globalThis[key];
});

function dashboard() {
  const opened = [];
  const prompts = [];
  const element = () => ({
    style: {}, dataset: {}, classList: { toggle() {} }, children: [],
    addEventListener() {}, setAttribute() {}, append() {}, appendChild() {},
    replaceChildren(...children) { this.children = children; }
  });
  const nodes = new Map();
  globalThis.document = {
    body: element(), createElement: element, createTextNode: text => ({ textContent: text }),
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, element());
      return nodes.get(id);
    }
  };
  globalThis.window = { innerWidth: 1440, open: url => opened.push(url) };
  globalThis.alert = () => {};
  globalThis.confirm = msg => { prompts.push(msg); return false; };
  return { opened, prompts };
}

test('only a boolean demo flag can skip live confirmation', () => {
  for (const demo of [false, 'false', 1, null, undefined, true]) {
    const { opened, prompts } = dashboard();
    app.renderTelemetry({ demo, connections: [row] }, true);
    app.sendToSoc();
    assert.equal(opened.length, demo === true ? 1 : 0);
    assert.equal(prompts.length, demo === true ? 0 : 1);
  }
});

test('a failed demo render cannot publish a previous live row', () => {
  const { opened, prompts } = dashboard();
  app.renderTelemetry({ demo: false, connections: [row] }, true);
  assert.throws(() => app.renderTelemetry({ demo: true, connections: [null] }, true));
  app.sendToSoc();
  assert.equal(opened.length, 0);
  assert.equal(prompts.length, 1);
});

test('malformed factors and nonfinite scores cannot corrupt a handoff', () => {
  dashboard();
  const event = app.socEvent({ ...row, risk_factors: [null], score: Infinity });
  assert.equal(event.abuse, 0);
  assert.equal(event.risk_score, 0);
  assert.equal(app.socEvent({ ...row, score: 125 }).abuse, 100);
});

test('pre-scored telemetry retains valid factors without breaking the render path', () => {
  dashboard();
  const valid = { label: 'Baseline', points: 5 };
  const data = { ...row, lat: 1, lon: 2, risk_factors: [null, { points: 10 }, valid] };
  app.renderTelemetry({ demo: true, connections: [data] }, true);
  const scored = app.scoreConnection(data);
  assert.equal(scored.risk_factors.length, 1);
  assert.equal(scored.risk_factors[0].label, valid.label);
  assert.ok(Number.isFinite(app.scoreConnection({ ...row, score: Infinity }).score));
});

test('a burst leaves one dismissible alert, unaffected by earlier timeouts', t => {
  dashboard();
  const timers = [];
  t.mock.method(globalThis, 'setTimeout', fn => timers.push(fn));
  const box = document.getElementById('alerts');
  document.createElement = () => ({
    append(...children) { this.children = children; },
    setAttribute() {},
    addEventListener(type, handler) { this[type] = handler; },
    remove() { box.children = box.children.filter(child => child !== this); }
  });
  for (let i = 0; i < 4; i++) app.showAlert('Alert ' + i, 'Example');
  assert.equal(box.children.length, 1);
  timers[0]();
  assert.equal(box.children.length, 1);
  const [body, close] = box.children[0].children;
  assert.equal(body.children[0].textContent, 'Alert 3');
  close.click();
  assert.equal(box.children.length, 0);
});

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const row = { ip: '192.0.2.5', port: 443, process: 'fixture', score: 90, risk_factors: [] };

function dashboard() {
  const opened = [];
  const prompts = [];
  const element = { style: {}, classList: { toggle() {} }, addEventListener() {}, replaceChildren() {} };
  const app = vm.createContext({
    document: { body: element, getElementById: () => element, addEventListener() {}, querySelectorAll: () => [] },
    window: { addEventListener() {}, open: url => opened.push(url) },
    setInterval() {}, setTimeout() {}, fetch: () => new Promise(() => {}),
    alert() {}, confirm: msg => { prompts.push(msg); return false; }, TextEncoder, btoa
  });
  vm.runInContext(source, app);
  app.updateCountryList = () => {};
  app.buildConnectionRow = () => element;
  return { app, opened, prompts };
}

test('only a boolean demo flag can skip live confirmation', () => {
  for (const demo of [false, 'false', 1, null, undefined, true]) {
    const { app, opened, prompts } = dashboard();
    app.renderTelemetry({ demo, connections: [row] }, true);
    app.sendToSoc();
    assert.equal(opened.length, demo === true ? 1 : 0);
    assert.equal(prompts.length, demo === true ? 0 : 1);
  }
});

test('a failed demo render cannot publish a previous live row', () => {
  const { app, opened } = dashboard();
  app.renderTelemetry({ demo: false, connections: [row] }, true);
  assert.throws(() => app.renderTelemetry({ demo: true, connections: [null] }, true));
  app.sendToSoc();
  assert.equal(opened.length, 0);
});

test('malformed factors and nonfinite scores cannot corrupt a handoff', () => {
  const { app } = dashboard();
  const event = app.socEvent({ ...row, risk_factors: [null], score: Infinity });
  assert.equal(event.abuse, 0);
  assert.equal(event.risk_score, 0);
  assert.equal(app.socEvent({ ...row, score: 125 }).abuse, 100);
});

test('pre-scored telemetry retains valid factors without breaking the render path', () => {
  const { app } = dashboard();
  const valid = { label: 'Baseline', points: 5 };
  const data = { ...row, lat: 1, lon: 2, risk_factors: [null, { points: 10 }, valid] };
  app.renderTelemetry({ demo: true, connections: [data] }, true);
  const scored = app.scoreConnection(data);
  assert.equal(scored.risk_factors.length, 1);
  assert.equal(scored.risk_factors[0].label, valid.label);
  assert.ok(Number.isFinite(app.scoreConnection({ ...row, score: Infinity }).score));
});

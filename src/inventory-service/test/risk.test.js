import { test } from 'node:test';
import assert from 'node:assert/strict';
import { riskScore, priority } from '../src/risk.js';

test('risk score combines CVSS and criticality', () => {
  assert.equal(riskScore(9.8, 5), 99);
  assert.equal(riskScore(5.0, 1), 41);
  assert.equal(riskScore(null, 3), 53);
});

test('KEV forces critical', () => {
  assert.equal(priority(30, true), 'critical');
  assert.equal(priority(85, false), 'critical');
  assert.equal(priority(65, false), 'high');
  assert.equal(priority(45, false), 'medium');
  assert.equal(priority(20, false), 'low');
});

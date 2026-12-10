import assert from 'node:assert/strict';
import test from 'node:test';
import { findExposedStaffInWindow } from '../store/kvs';

test('findExposedStaffInWindow returns zero exposure when no other staff viewed in window', () => {
  const result = findExposedStaffInWindow({
    views: [
      { accountId: 'author-1', name: 'External Sender', viewedAtMs: 10_500 },
      { accountId: 'staff-1', name: 'Amaka', viewedAtMs: 20_000 }, // viewed AFTER neutralization
    ],
    windowStartMs: 10_000,
    windowEndMs: 12_000,
    authorId: 'author-1',
  });
  assert.equal(result.exposedStaff.length, 0);
  assert.equal(result.windowMs, 2000);
});

test('findExposedStaffInWindow flags non-author staff who viewed during interception window', () => {
  const result = findExposedStaffInWindow({
    views: [
      { accountId: 'staff-1', name: 'Amaka', viewedAtMs: 10_800 },
      { accountId: 'staff-1', name: 'Amaka', viewedAtMs: 11_200 },
      { accountId: 'staff-2', name: 'David', viewedAtMs: 8_000 }, // within 5 s lookback
    ],
    windowStartMs: 10_000,
    windowEndMs: 12_000,
    authorId: 'author-1',
  });
  assert.equal(result.exposedStaff.length, 2);
  assert.deepEqual(
    result.exposedStaff.map((s) => s.name).sort(),
    ['Amaka', 'David'],
  );
});

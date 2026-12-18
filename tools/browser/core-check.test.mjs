// Unit tests of the deadlines in core-check.mjs: no build or browser needed.
import assert from 'node:assert/strict';
import test from 'node:test';
import { Worker } from 'node:worker_threads';
import { runCoreCheck } from './core-check.mjs';

// The worker interface core-check.mjs uses, over a script that decides what to post.
function fakeWorker(script) {
  const worker = {
    terminated: false,
    request: undefined,
    postMessage(request) { worker.request = request; queueMicrotask(() => script(message => worker.onmessage({ data: message }), worker)); },
    terminate() { worker.terminated = true; },
  };
  return worker;
}

test('resolves with the report of the done message and terminates the worker', async () => {
  const worker = fakeWorker((post) => {
    post({ type: 'progress', stage: 'loaded' });
    post({ type: 'progress', stage: 'refused' });
    post({ type: 'progress', stage: 'recovered' });
    post({ type: 'done', report: { passed: true } });
  });
  assert.deepEqual(await runCoreCheck({ worker, request: { threads: 2 } }), { passed: true });
  assert.deepEqual(worker.request, { threads: 2 });
  assert.ok(worker.terminated);
});

test('rejects with the message of an error message', async () => {
  const worker = fakeWorker((post) => post({ type: 'error', message: 'Error: a bulk root differs' }));
  await assert.rejects(runCoreCheck({ worker, request: {} }), /a bulk root differs/);
  assert.ok(worker.terminated);
});

test('rejects on a worker error', async () => {
  const worker = fakeWorker((_, self) => self.onerror({ message: 'script failed' }));
  await assert.rejects(runCoreCheck({ worker, request: {} }), /worker error: script failed/);
  assert.ok(worker.terminated);
});

test('rejects a worker that posts nothing', async () => {
  const worker = fakeWorker(() => {});
  await assert.rejects(runCoreCheck({ worker, request: {}, idleMs: 30 }), /no progress for 30 ms after the start stage/);
  assert.ok(worker.terminated);
});

test('rejects a worker that stops after a stage other than refused at the idle deadline', async () => {
  const worker = fakeWorker((post) => post({ type: 'progress', stage: 'pool' }));
  const started = Date.now();
  await assert.rejects(runCoreCheck({ worker, request: {}, idleMs: 400, recoveryMs: 20 }), /no progress for 400 ms after the pool stage/);
  assert.ok(Date.now() - started >= 350);
  assert.ok(worker.terminated);
});

test('rejects a worker that stalls after a refusal at the shorter deadline', async () => {
  const worker = fakeWorker((post) => post({ type: 'progress', stage: 'refused' }));
  const started = Date.now();
  await assert.rejects(runCoreCheck({ worker, request: {}, idleMs: 60_000, recoveryMs: 40 }), /stalled after a wrong-typed argument was refused/);
  assert.ok(Date.now() - started < 5_000);
  assert.ok(worker.terminated);
});

test('a worker that answers after a refusal is not stalled', async () => {
  const worker = fakeWorker((post) => {
    post({ type: 'progress', stage: 'refused' });
    setTimeout(() => post({ type: 'progress', stage: 'recovered' }), 10);
    setTimeout(() => post({ type: 'done', report: { passed: true } }), 20);
  });
  assert.deepEqual(await runCoreCheck({ worker, request: {}, recoveryMs: 500 }), { passed: true });
});

test('terminates a thread that spins forever after a refusal', async () => {
  const thread = new Worker(`
    const { parentPort } = require('node:worker_threads');
    parentPort.postMessage({ type: 'progress', stage: 'refused' });
    for (;;) {}
  `, { eval: true });
  const worker = {
    postMessage() {},
    terminate() { return thread.terminate(); },
  };
  const exited = new Promise((resolve) => thread.once('exit', resolve));
  thread.on('message', (data) => worker.onmessage({ data }));
  thread.on('error', (error) => worker.onerror(error));
  await assert.rejects(runCoreCheck({ worker, request: {}, recoveryMs: 100 }), /stalled after a wrong-typed argument was refused/);
  await exited;
});

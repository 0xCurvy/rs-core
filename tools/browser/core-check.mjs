// Runs core-worker.mjs and enforces its deadlines.
//
// `runCoreCheck({worker, request, idleMs, recoveryMs})` posts `request` to
// `worker`, a Web Worker or an object with the same `postMessage`, `terminate`,
// `onmessage` and `onerror`, and resolves with the report of its `done`
// message. It rejects, and terminates the worker, when
//
// - the worker posts an `error` message or fires `onerror`;
// - it posts nothing for `idleMs` (default 60 s);
// - it does not post another message within `recoveryMs` (default 15 s) of the
//   `refused` stage, the stage after which every call is a successful one: a
//   module that stalls after a wrong-typed argument was refused.
//
// A hung worker cannot be interrupted from inside, so the deadlines belong to
// the page that owns it.
export const REFUSED_STAGE = 'refused';

export function runCoreCheck({ worker, request, idleMs = 60_000, recoveryMs = 15_000 }) {
  return new Promise((resolve, reject) => {
    let stage = 'start';
    let timer;
    const finish = (settle, value) => {
      clearTimeout(timer);
      worker.terminate();
      settle(value);
    };
    const arm = () => {
      clearTimeout(timer);
      const afterRefusal = stage === REFUSED_STAGE;
      const limit = afterRefusal ? recoveryMs : idleMs;
      const message = afterRefusal
        ? `the module stalled after a wrong-typed argument was refused: no answer within ${limit} ms`
        : `the core check made no progress for ${limit} ms after the ${stage} stage`;
      timer = setTimeout(() => finish(reject, new Error(message)), limit);
    };
    worker.onmessage = ({ data }) => {
      if (data.type === 'progress') {
        stage = data.stage;
        arm();
      } else if (data.type === 'done') {
        finish(resolve, data.report);
      } else if (data.type === 'error') {
        finish(reject, new Error(data.message));
      }
    };
    worker.onerror = (event) => finish(reject, new Error(`worker error: ${event.message ?? event}`));
    arm();
    worker.postMessage(request);
  });
}

// The worker of core-check.html: loads the core WASM module, starts its thread
// pool and runs core-suite.mjs, posting `{type: 'progress', stage}` as the suite
// advances and then `{type: 'done', report}` or `{type: 'error', message}`.
//
// The request is `{moduleUrl, threads, features, vectorsUrl}`: the module's URL,
// the pool size (0 for a portable build), what the build contains
// (`{threaded, bls12381}`) and the directory of the committed vectors.
import { runCoreSuite, vectorFiles } from './core-suite.mjs';

async function fetchJson(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`fetch failed: ${url} (${response.status})`);
  return response.json();
}

self.onmessage = async ({ data: request }) => {
  const post = (message) => self.postMessage(message);
  try {
    const wasm = await import(request.moduleUrl);
    await wasm.default();
    post({ type: 'progress', stage: 'loaded' });
    if (request.threads) await wasm.initThreadPool(request.threads);
    post({ type: 'progress', stage: 'pool' });
    const vectors = Object.fromEntries(await Promise.all(Object.entries(vectorFiles)
      .map(async ([name, file]) => [name, await fetchJson(`${request.vectorsUrl}${file}`)])));
    const report = await runCoreSuite(wasm, vectors, request.features, (stage) => post({ type: 'progress', stage }));
    post({ type: 'done', report });
  } catch (error) {
    post({ type: 'error', message: String(error), stack: error?.stack });
  }
};

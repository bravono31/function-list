// 暗号化して置いたファイルを、読み込むたびに復号して渡す（D526）。鍵は入口（gate.html）がこの端末の IndexedDB に残す。
// ファイルの形：先頭 1 バイト＝gzip したか、続く 12 バイト＝IV、残り＝AES-GCM の暗号文。番地を AAD にして、中身の入れ替えを防ぐ。
const TYPE = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', webp: 'image/webp', png: 'image/png', svg: 'image/svg+xml', json: 'application/json' };

async function open(buf, key, path) {
  const b = new Uint8Array(buf);
  const out = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(1, 13), additionalData: new TextEncoder().encode(path) }, key, b.subarray(13));
  return b[0] ? new Response(new Blob([out]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer() : out;
}
/** 残してある鍵と期限 [ms]。期限の無いもの（管理者のパスワードで開いた端末）は Infinity（D527） */
const saved = () => new Promise((ok, no) => {
  const r = indexedDB.open('function-list', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('key');
  r.onerror = () => no(r.error);
  r.onsuccess = () => { const t = r.result.transaction('key'), s = t.objectStore('key'), k = s.get('content'), u = s.get('until'); t.oncomplete = () => { r.result.close(); ok({ key: k.result, until: u.result ?? Infinity }); }; t.onerror = () => no(t.error); };
});
let own = null;

async function answer(request, path) {
  if (!own?.key || Date.now() >= own.until) own = await saved();      // 切れていたら読み直す（入口で入れ直したものを拾う）
  const key = Date.now() < own.until ? own.key : null;
  const page = path === '' || path.endsWith('/') ? `${path}page.enc` : null;
  if (!key) return fetch(request);
  const res = await fetch(new URL(page ?? path, self.registration.scope), page ? { cache: 'no-cache' } : undefined);
  if (!res.ok) return res;
  try {
    const body = await open(await res.arrayBuffer(), key, page ?? path);
    return new Response(body, { headers: { 'content-type': TYPE[page ? 'html' : path.split('.').pop()] ?? 'application/octet-stream' } });
  } catch {
    own = null;                                   // 鍵が変わった。入口に戻る（入口が、合わない鍵を消す）
    return page ? fetch(request) : Response.error();
  }
}
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url), scope = self.registration.scope;
  if (e.request.method !== 'GET' || !u.href.startsWith(scope)) return;
  const path = decodeURIComponent((u.origin + u.pathname).slice(scope.length));
  if (path !== 'sw.js') e.respondWith(answer(e.request, path));
});

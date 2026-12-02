/* DeceptiScan service worker.
 *
 * Strategy overview:
 *   - App shell assets: stale-while-revalidate so updates are picked up
 *     without keeping users on stale CSS/JS forever.
 *   - Page navigations: network-first with a cached offline fallback.
 *   - Authenticated/dynamic responses: never cached.
 */

const CACHE_VERSION = "v1";
const CACHE_PREFIX = "deceptiscan-";
const STATIC_CACHE = `${CACHE_PREFIX}static-${CACHE_VERSION}`;
const OFFLINE_URL = "{{ url_for('pwa.offline') }}";
const MANIFEST_URL = "{{ url_for('pwa.manifest') }}";

const PRECACHE_URLS = [
    OFFLINE_URL,
    MANIFEST_URL,
    "{{ url_for('static', filename='css/output.css') }}",
    "{{ url_for('static', filename='css/sidebar.css') }}",
    "{{ url_for('static', filename='js/pwa.js') }}",
    "{{ url_for('static', filename='js/home.js') }}",
    "{{ url_for('static', filename='js/dashboard.js') }}",
    "{{ url_for('static', filename='js/auth.js') }}",
    "{{ url_for('static', filename='js/scan.js') }}",
    "{{ url_for('static', filename='js/address.js') }}",
    "{{ url_for('static', filename='images/DS-Logo.png') }}",
    "{{ url_for('static', filename='images/logo.svg') }}",
    "{{ url_for('static', filename='images/icons/icon-192.png') }}",
    "{{ url_for('static', filename='images/icons/icon-512.png') }}",
    "{{ url_for('static', filename='images/icons/apple-touch-icon.png') }}",
];

const FONT_HOSTS = new Set(["fonts.googleapis.com", "fonts.gstatic.com"]);

self.addEventListener("install", (event) => {
    event.waitUntil(
        (async () => {
            const cache = await caches.open(STATIC_CACHE);
            await cache.addAll(PRECACHE_URLS);
        })()
    );
});

self.addEventListener("activate", (event) => {
    event.waitUntil(
        (async () => {
            const keys = await caches.keys();
            await Promise.all(
                keys
                    .filter(
                        (key) =>
                            key.startsWith(CACHE_PREFIX) && key !== STATIC_CACHE
                    )
                    .map((key) => caches.delete(key))
            );
            await self.clients.claim();
        })()
    );
});

self.addEventListener("message", (event) => {
    if (event.data && event.data.type === "SKIP_WAITING") {
        self.skipWaiting();
    }
});

async function staleWhileRevalidate(request) {
    const cache = await caches.open(STATIC_CACHE);
    const cached = await cache.match(request);

    const network = fetch(request)
        .then((response) => {
            if (
                response &&
                (response.ok || response.type === "opaque") &&
                !response.headers.get("Cache-Control")?.includes("no-store")
            ) {
                cache.put(request, response.clone()).catch(() => {});
            }
            return response;
        })
        .catch(() => null);

    return cached || (await network) || new Response("", { status: 504 });
}

async function networkFirstPage(request) {
    try {
        return await fetch(request);
    } catch (error) {
        const cache = await caches.open(STATIC_CACHE);
        const offline = await cache.match(OFFLINE_URL);
        if (offline) return offline;

        return new Response(
            "<!doctype html><title>Offline</title><p>You are offline and this page is not cached.</p>",
            {
                status: 503,
                headers: { "Content-Type": "text/html; charset=utf-8" },
            }
        );
    }
}

self.addEventListener("fetch", (event) => {
    const { request } = event;
    if (request.method !== "GET") return;

    const url = new URL(request.url);

    if (request.mode === "navigate") {
        event.respondWith(networkFirstPage(request));
        return;
    }

    if (url.origin === self.location.origin) {
        if (
            url.pathname.startsWith("/static/") ||
            url.pathname === MANIFEST_URL
        ) {
            event.respondWith(staleWhileRevalidate(request));
        }
        return;
    }

    if (FONT_HOSTS.has(url.hostname)) {
        event.respondWith(staleWhileRevalidate(request));
    }
});

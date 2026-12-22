// IRIS service worker: app shell offline, mail data never cached here.
// API and auth requests always go to the network; message bodies live
// in IndexedDB under the app's own rules (src/offline-cache.ts), not in
// the Cache Storage this worker manages.
var VERSION = 'iris-shell-v1'
var SHELL = [
  '/',
  '/early.js',
  '/site.webmanifest',
  '/favicon.svg',
  '/favicon.ico',
  '/icon-192.png',
  '/icon-512.png',
  '/icon-maskable-512.png',
  '/apple-touch-icon.png',
  '/mascot-sprite.svg',
]

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches
      .open(VERSION)
      .then(function (cache) {
        return cache.addAll(SHELL)
      })
      .then(function () {
        return self.skipWaiting()
      }),
  )
})

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches
      .keys()
      .then(function (keys) {
        return Promise.all(
          keys
            .filter(function (k) {
              return k !== VERSION
            })
            .map(function (k) {
              return caches.delete(k)
            }),
        )
      })
      .then(function () {
        return self.clients.claim()
      }),
  )
})

function staleWhileRevalidate(event) {
  // waitUntil keeps the worker alive until the cache put lands;
  // without it the browser may kill the worker after responding
  // and the revalidation write is lost.
  var network = caches.open(VERSION).then(function (cache) {
    return fetch(event.request).then(function (res) {
      if (!res.ok) return res
      return cache.put(event.request, res.clone()).then(function () {
        return res
      })
    })
  })
  event.waitUntil(network.catch(function () {}))
  event.respondWith(
    caches.open(VERSION).then(function (cache) {
      return cache.match(event.request).then(function (hit) {
        return (
          hit ||
          network.catch(function () {
            return hit
          })
        )
      })
    }),
  )
}

self.addEventListener('fetch', function (event) {
  var url = new URL(event.request.url)
  // Never intercept API/auth: mail data and sessions are network-only
  // here. Mutations are never cached, full stop.
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/'))
    return
  if (event.request.method !== 'GET') return
  // Navigations: network first so a new deploy lands immediately,
  // cached shell when offline.
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request).catch(function () {
        return caches.match('/')
      }),
    )
    return
  }
  // Hashed build assets and fonts: stale-while-revalidate.
  if (
    url.origin === self.location.origin &&
    (url.pathname.startsWith('/assets/') || SHELL.indexOf(url.pathname) >= 0)
  ) {
    staleWhileRevalidate(event)
    return
  }
  if (
    url.hostname === 'fonts.googleapis.com' ||
    url.hostname === 'fonts.gstatic.com'
  ) {
    staleWhileRevalidate(event)
  }
})

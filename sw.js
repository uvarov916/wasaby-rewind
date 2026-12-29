'use strict';
/* Раньше этот файл раздавал сайт из памяти браузера. Больше он не нужен: стирает за собой и отключается. */
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(caches.delete('wasaby-'+(/\/draft\/$/.test(new URL(self.registration.scope).pathname)?'draft-':'')+'rewind-open').then(()=>self.registration.unregister())));

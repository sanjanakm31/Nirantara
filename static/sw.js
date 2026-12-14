const CACHE='nirantara-shell-v4';
const SHELL=['/','/static/styles.css','/static/vendor/maplibre-gl/maplibre-gl.css','/static/app.js','/static/logo-mark.svg','/manifest.webmanifest'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL))));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k))))));
self.addEventListener('fetch',event=>{
 const url=new URL(event.request.url);
 if(event.request.method!=='GET'||url.pathname.startsWith('/api/')||url.pathname.startsWith('/uploads/')||url.pathname.startsWith('/static/demo/')) return;
 if(url.origin===location.origin){event.respondWith(caches.match(event.request).then(hit=>hit||fetch(event.request).then(response=>{if(response.ok){const clone=response.clone();caches.open(CACHE).then(c=>c.put(event.request,clone));}return response;}).catch(()=>caches.match('/'))));}
});

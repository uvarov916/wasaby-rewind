'use strict';
/* Сайт лежит в репозитории зашифрованным. После верного пароля эта страница скачивает его, расшифровывает
   и открывает прямо у себя: фотографии, шрифты и код берутся из памяти, по одному с сервера ничего не грузится.
   Скачанное остаётся в браузере, поэтому в следующий раз сайт открывается сразу. */
(()=>{
const $=s=>document.querySelector(s),root=new URL('./',location.href.split('#')[0]),wait=ms=>new Promise(done=>setTimeout(done,ms));
const types={svg:'image/svg+xml',webp:'image/webp',mp3:'audio/mpeg',woff2:'font/woff2',js:'text/javascript'};
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)),text=b=>new TextDecoder().decode(b);
// Пробелы вместо дефисов и большие буквы не мешают.
const clean=s=>s.trim().toLowerCase().replace(/[\s_–—-]+/g,'-');
const say=t=>{$('#say').textContent=t},note=t=>{$('#note').textContent=t};
let opened=false;
// Черновик живёт рядом, в папке draft. Память у него своя, чтобы проверка не задела настоящий сайт.
const trial=/\/draft\/$/.test(root.pathname)?'draft-':'';
if(trial)window.DRAFT=true;
const prefix='wasaby-'+trial;
if(prefix){
 // При запрете памяти остаёмся в пределах вкладки. Ключи соседнего сайта не читаем.
 const real=(()=>{try{return window.localStorage}catch{return null}})(),fallback=new Map();
 const scoped={
  getItem(k){try{if(real)return real.getItem(prefix+k)}catch{}return fallback.get(k)??null},
  setItem(k,v){try{if(real)return real.setItem(prefix+k,v)}catch{}fallback.set(k,String(v))},
  removeItem(k){try{real?.removeItem(prefix+k)}catch{}fallback.delete(k)}
 };
 Object.defineProperty(window,'localStorage',{configurable:true,value:scoped});
}
// Тема та же, что выбрана на самом сайте, а в первый раз как в системе.
let shade='';try{shade=localStorage.getItem('rewind-theme')||''}catch{}
document.documentElement.dataset.theme=shade||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');
if(document.documentElement.dataset.theme==='dark')$('meta[name=theme-color]').content='#141b22';

/* Память браузера. Ключ хранится так, что прочитать его обратно нельзя, а сайт лежит зашифрованным. */
const base=(name,store,mode,act)=>new Promise((ok,no)=>{
 const r=indexedDB.open(prefix+name,1);r.onupgradeneeded=()=>r.result.createObjectStore(store);r.onerror=()=>no(r.error);r.onblocked=()=>no(Error('занято'));
 r.onsuccess=()=>{const t=r.result.transaction(store,mode),q=act(t.objectStore(store));t.oncomplete=()=>{ok(q.result);r.result.close()};t.onerror=t.onabort=()=>{no(t.error);r.result.close()}}
});
// Если браузер молчит дольше двух секунд, обходимся без его памяти.
const soft=p=>Promise.race([p.catch(()=>null),wait(2000).then(()=>null)]);
const key={get:()=>soft(base('rewind-key','k','readonly',s=>s.get('key'))),put:k=>soft(base('rewind-key','k','readwrite',s=>s.put(k,'key'))),drop:()=>soft(base('rewind-key','k','readwrite',s=>s.delete('key')))};
const box={get:n=>soft(base('rewind-box','f','readonly',s=>s.get(n))),put:(n,v)=>base('rewind-box','f','readwrite',s=>s.put(v,n)).catch(()=>null)};

async function fromPassword(word,site){
 const raw=await crypto.subtle.importKey('raw',new TextEncoder().encode(clean(word)),'PBKDF2',false,['deriveKey']);
 return {k:await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:bytes(site.salt),iterations:site.rounds},raw,{name:'AES-GCM',length:256},false,['decrypt'])}
}
const hex=a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');
// Личная ссылка: из кода получаются ключ, метка человека и его тайный знак. Метка говорит сайту, кто пришёл, а знаком он подписывает своё прохождение.
async function fromCode(code,site){
 const raw=await crypto.subtle.importKey('raw',new TextEncoder().encode(code.toLowerCase().replace(/[^a-z0-9]/g,'')),'PBKDF2',false,['deriveBits']);
 const all=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:bytes(site.salt),iterations:site.rounds},raw,512));
 return {k:await crypto.subtle.importKey('raw',all.slice(0,32),'AES-GCM',false,['decrypt']),who:hex(all.slice(32,48)),token:hex(all.slice(48))}
}
// Верный ли пароль, видно сразу: им закрыт ключ от сайта. У каждой личной ссылки ключ закрыт отдельно.
async function siteKey({k,who},site){
 try{const [iv,shut]=who?site.people[who]:[site.keyIv,site.key];return await crypto.subtle.importKey('raw',await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(iv)},k,bytes(shut)),'AES-GCM',false,['decrypt'])}catch{return null}
}
/* Скачивание. Если связь замолчала, соединяемся заново и продолжаем с того же места. */
async function pull(pack,moved,fresh=''){
 const all=new Uint8Array(pack.size);let at=0,tries=0,since=0;
 while(at<pack.size){
  const stop=new AbortController();let timer=0;const alive=()=>{clearTimeout(timer);timer=setTimeout(()=>stop.abort(),9000)};
  try{
   alive();
   const r=await fetch(new URL(pack.name+'?v='+pack.hash+fresh,root),{signal:stop.signal,headers:at?{Range:`bytes=${at}-`}:{}});
   if(!r.ok)throw Error('нет файла '+pack.name);
   if(at&&r.status!==206){moved(-at);at=0}
   if(r.body?.getReader){
    const reader=r.body.getReader();
    for(;;){alive();const {done,value}=await reader.read();if(done)break;if(at+value.length>pack.size)throw Error('лишнее в файле '+pack.name);all.set(value,at);at+=value.length;moved(value.length)}
   }else{const value=new Uint8Array(await r.arrayBuffer());if(at+value.length>pack.size)throw Error('лишнее в файле '+pack.name);all.set(value,at);at+=value.length;moved(value.length)}
   if(at<pack.size)throw Error('файл скачался не целиком')
  }catch(e){
   if(at-since>65536){tries=0;since=at}
   if(++tries>4)throw e;await wait(500*tries)
  }finally{clearTimeout(timer)}
 }
 return all
}
/* Код лежит сжатым (deflate). Распаковываем сами: у старых телефонов встроенной распаковки нет. */
function inflate(src,size){
 const out=new Uint8Array(size);let at=0,pos=0,hold=0,bits=0;
 const need=n=>{while(bits<n){hold|=src[pos++]<<bits;bits+=8}const v=hold&(1<<n)-1;hold>>>=n;bits-=n;return v};
 const tree=lens=>{const count=new Uint16Array(16),symbol=new Uint16Array(lens.length),from=new Uint16Array(17);for(const l of lens)count[l]++;count[0]=0;for(let i=1;i<16;i++)from[i+1]=from[i]+count[i];lens.forEach((l,s)=>{if(l)symbol[from[l]++]=s});return {count,symbol}};
 const take=({count,symbol})=>{let code=0,first=0,index=0;for(let n=1;n<16;n++){code|=need(1);const c=count[n];if(code-c<first)return symbol[index+code-first];index+=c;first=first+c<<1;code<<=1}throw Error('распаковка')};
 const lenBase=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258],lenMore=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
 const farBase=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577],farMore=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13],order=[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
 for(let last=0;!last;){
  last=need(1);const kind=need(2);
  if(kind===0){hold=bits=0;const n=src[pos]|src[pos+1]<<8;pos+=4;out.set(src.subarray(pos,pos+n),at);at+=n;pos+=n;continue}
  let main,far;
  if(kind===1){main=tree(Uint8Array.from({length:288},(_,i)=>i<144?8:i<256?9:i<280?7:8));far=tree(new Uint8Array(30).fill(5))}
  else{
   const a=need(5)+257,b=need(5)+1,c=need(4)+4,small=new Uint8Array(19),lens=new Uint8Array(a+b);for(let i=0;i<c;i++)small[order[i]]=need(3);const t=tree(small);
   for(let i=0;i<a+b;){const s=take(t);if(s<16){lens[i++]=s;continue}const v=s===16?lens[i-1]:0;let n=s===16?3+need(2):s===17?3+need(3):11+need(7);while(n--)lens[i++]=v}
   main=tree(lens.slice(0,a));far=tree(lens.slice(a))
  }
  for(;;){const s=take(main);if(s<256){out[at++]=s;continue}if(s===256)break;const n=lenBase[s-257]+need(lenMore[s-257]),f=take(far),d=farBase[f]+need(farMore[f]);for(let i=0;i<n;i++,at++)out[at]=out[at-d]}
 }
 if(at!==size)throw Error('распаковка');return out
}
async function unpack(inner,pack,data){
 let plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(pack.iv)},inner,data));if(pack.zip)plain=inflate(plain,pack.zip);
 const head=new DataView(plain.buffer,plain.byteOffset).getUint32(0),files={};let at=4+head;
 for(const [name,size] of JSON.parse(text(plain.subarray(4,4+head)))){files[name]=plain.subarray(at,at+size);at+=size}
 return files
}
// Берём часть сайта из памяти браузера, если она не менялась. Иначе качаем.
async function part(inner,pack,moved){
 const old=await box.get(pack.name);
 if(old?.hash===pack.hash)try{const files=await unpack(inner,pack,old.data);moved(pack.size);return {files}}catch{}
 const data=await pull(pack,moved);
 try{return {files:await unpack(inner,pack,data),data,pack}}
 catch{const again=await pull(pack,()=>{},'&t='+Date.now());return {files:await unpack(inner,pack,again),data:again,pack}}
}
const link=(name,data)=>URL.createObjectURL(new Blob([data],{type:types[name.split('.').pop()]||'application/octet-stream'}));
/* Ставит страницу сайта на место этой. */
function start(files){
 const FILES=window.FILES={},code={};
 for(const [name,data] of Object.entries(files))if(/\.(js|css|html)$/.test(name))code[name]=text(data);else FILES[name]=link(name,data);
 const page=new DOMParser().parseFromString(code['index.html'],'text/html');
 // В ссылке с ключом может стоять страница, которую надо открыть: #k=пароль&to=/ratings
 dropKey();opened=true;
 for(const l of page.querySelectorAll('link[rel=stylesheet]')){const s=document.createElement('style');s.textContent=code[l.getAttribute('href')].replace(/url\((["']?)([\w./-]+)\1\)/g,(all,q,path)=>FILES[path]?`url(${FILES[path]})`:all);document.head.append(s)}
 for(const l of document.querySelectorAll('link[rel=stylesheet]'))l.remove();
 const names=[...page.querySelectorAll('script[src]')].map(s=>s.getAttribute('src'));
 document.body.className='';document.body.replaceChildren(...[...page.body.childNodes].map(n=>document.importNode(n,true)));
 for(const name of names){const s=document.createElement('script');s.async=false;s.src=link(name,code[name]+'\n//# sourceURL='+name);document.head.append(s)}
}
// Ссылка коллеги открывает сайт, но свою личную в памяти не вытесняет: в следующий раз человек снова войдёт как он сам.
async function keep(k,site){
 let mine='';try{mine=localStorage.getItem('rewind-mark')||''}catch{}
 if(mine&&mine!==k.who&&site.people?.[mine]&&(await key.get())?.who===mine)return;
 await key.put(k)
}
async function unlock(k,site,fresh=false){
 const inner=await siteKey(k,site);if(!inner)return false;
 window.ENTRY={id:k.who||'',token:k.token||'',fresh};
 const now=site.packs.filter(p=>!p.later),total=now.reduce((n,p)=>n+p.size,0),bar=$('.bar i');let got=0;
 note('');say('');document.body.className='work';
 // Из памяти сайт открывается мгновенно, полоску и слова показываем, только если правда качаем.
 const slow=[setTimeout(()=>{say('Наряжаем ёлку, это пара секунд.');$('.bar').hidden=false},250),setTimeout(()=>say('Интернет медленный, но мы почти.'),9000)];
 const parts=await Promise.all(now.map(p=>part(inner,p,n=>{got+=n;bar.style.width=Math.max(4,100*got/total)+'%'}))).finally(()=>slow.forEach(clearTimeout));
 start(Object.assign({},...parts.map(p=>p.files)));
 (async()=>{
  await keep(k,site);for(const p of parts)if(p.data)await box.put(p.pack.name,{hash:p.pack.hash,data:p.data});await box.put('site',site);
  // Музыка тяжёлая, её докачиваем, когда сайт уже открыт.
  for(const pack of site.packs.filter(p=>p.later)){
   await wait(150);const p=await part(inner,pack,()=>{});for(const [name,data] of Object.entries(p.files))window.FILES[name]=link(name,data);
   dispatchEvent(new Event('files'));if(p.data)await box.put(pack.name,{hash:pack.hash,data:p.data})
  }
 })().catch(()=>{});
 return true
}
// Без связи сайт открылся по старой записи, а ссылку за это время отключили: закрываем.
async function gone(k,now){if(!now||await siteKey(k,now))return;await key.drop();await box.put('site',now);history.replaceState(null,'',root.pathname+'#me=0');location.reload()}
const carries=()=>/^#(k|me)=/.test(location.hash);
function dropKey(){if(carries())history.replaceState(null,'',root.pathname+'#'+(location.hash.split('&to=')[1]||'/'))}
const ask=()=>{document.body.className='';$('.bar').hidden=true;$('#pass').disabled=$('form button').disabled=false;say('Сайт для своих. Открой свою личную ссылку, и праздник начнётся.')};
function failed(){
 document.body.className='work';$('.bar').hidden=true;say('Сайт не скачался.');note('Проверь интернет. Если он работает, попробуй другую сеть или включи VPN.');$('#again').hidden=false
}
async function info(){
 for(let i=0;;i++){
  const stop=new AbortController(),timer=setTimeout(()=>stop.abort(),8000);
  try{const r=await fetch(new URL('site.json',root),{cache:'no-store',signal:stop.signal});if(!r.ok)throw 0;return await r.json()}catch{if(i>1)return null;await wait(600)}finally{clearTimeout(timer)}
 }
}
(async()=>{
 // Раньше сайт раздавал фоновый процесс браузера. На телефонах он терял фотографии, поэтому убираем его.
 try{navigator.serviceWorker?.getRegistrations().then(l=>l.filter(r=>r.scope===root.href).forEach(r=>r.unregister())).catch(()=>{});window.caches?.delete(prefix+'rewind-open').catch(()=>{})}catch{}
 $('#again').onclick=()=>location.reload();
 const hello=setTimeout(()=>say('Открываем…'),900),old=await box.get('site'),asked=info();
 // Вышла ли новая версия, ждём недолго: без сети открываем то, что уже скачано.
 const site=(old?await Promise.race([asked,wait(2500)]):await asked)||old;clearTimeout(hello);
 if(!site){failed();return}
 const form=$('#form'),pass=$('#pass');
 form.onsubmit=async e=>{
  e.preventDefault();if(!pass.value.trim())return;
  note('');pass.disabled=form.querySelector('button').disabled=true;
  try{
   if(await unlock(await fromPassword(pass.value,site),site))return;
   ask();note('Пароль не подошёл. Проверь раскладку: слова латиницей, через дефис.');form.classList.remove('shake');void form.offsetWidth;form.classList.add('shake');pass.select()
  }catch(x){console.error(x);failed()}
 };
 // Ссылка с ключом открывает сайт сама. Иначе пробуем ключ, который остался с прошлого раза.
 // Личную ссылку пробуем первой, даже если сайт уже открывали: по ней видно, кто пришёл.
 const [,kind,linked='']=location.hash.split('&to=')[0].match(/^#(k|me)=(.*)$/)?.map(s=>{try{return decodeURIComponent(s)}catch{return ''}})||[];let why='';
 try{
  if(kind==='me'){say('Узнаём тебя…');if(linked&&await unlock(await fromCode(linked,site),site,true))return;ask();note('Эта ссылка больше не работает. Новую, личную, ищи в сообщениях от Ивана в Saby.');return}
  let saved=await key.get();if(saved&&!saved.k)saved={k:saved};
  if(saved){if(await unlock(saved,site)){if(site===old)asked.then(now=>gone(saved,now));return}await key.drop();why='Старая ссылка больше не работает. Новую, личную, ищи в сообщениях от Ивана в Saby.'}
  if(kind==='k'&&linked){if(await unlock(await fromPassword(linked,site),site))return;why='Старая ссылка больше не работает. Новую, личную, ищи в сообщениях от Ивана в Saby.'}
 }catch(x){console.error(x);failed();return}
 ask();note(why);pass.focus()
})();
// Ссылку с ключом вставили в эту же вкладку: до входа пробуем её, после входа просто убираем ключ из адреса.
addEventListener('hashchange',()=>{if(!carries())return;if(opened&&location.hash.startsWith('#k='))dropKey();else location.reload()});
})();

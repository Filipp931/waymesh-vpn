// Device credentials never pass through the owner API helper.
const renderDevice = (() => {
 const utf8 = new TextEncoder();
 const encode = text => utf8.encode(text);
 const uuid = id => Uint8Array.from(id.replaceAll('-', '').match(/../g), hex => parseInt(hex,16));
 function integer(value, size) {
  const view = new DataView(new ArrayBuffer(size));
  if (size === 4) view.setUint32(0, value);
  else view.setBigInt64(0, BigInt(value));
  return new Uint8Array(view.buffer);
 }
 async function sign(key, bytes) {
  return Array.from(new Uint8Array(await crypto.subtle.sign('Ed25519', key, new Uint8Array(bytes))));
 }

 // Byte layout is shared with crates/access/src/proof.rs. Lengths count UTF-8 bytes.
 async function prepare(token, model, os) {
  const {publicKey, privateKey} = await crypto.subtle.generateKey('Ed25519', false, ['sign','verify']);
  const public_key = Array.from(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)));
  const request_id = crypto.randomUUID();
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encode(token)));
  const bytes = [...encode('waymesh:claim:v1\0'), ...hash, ...uuid(request_id), ...public_key];
  for (const label of [model, os]) {
   const value = encode(label);
   bytes.push(...integer(value.length, 4), ...value);
  }
  const signature = await sign(privateKey, bytes);
  // Test CryptoKey serialization and commit before consuming the single-use invitation.
  await storage('readwrite', store => {
   store.add(privateKey, request_id);
   return store.delete(request_id);
  });
  return {privateKey, claim:{request_id, public_key, model, os, signature}};
 }

 async function profile({id, privateKey}) {
  const nonce = crypto.randomUUID(), issued_at = Math.floor(Date.now()/1000);
  const bytes = [...encode('waymesh:profile:v1\0'), ...uuid(id), ...uuid(nonce), ...integer(issued_at, 8)];
  const signature = await sign(privateKey, bytes);
  return post('profile', {device_id:id, nonce, issued_at, signature});
 }

 function storage(mode, operation) {
  return new Promise((resolve, reject) => {
   const open = indexedDB.open('waymesh-devices', 1);
   open.onupgradeneeded = () => open.result.createObjectStore('devices');
   open.onerror = open.onblocked = () => reject(new Error('storage'));
   open.onsuccess = () => {
    const db = open.result;
    try {
     const tx = db.transaction('devices', mode);
     tx.onabort = () => reject(new Error('storage'));
     const result = operation(tx.objectStore('devices'));
     tx.oncomplete = () => resolve(result.result);
    } catch (error) {
     reject(error);
    } finally {
     db.close();
    }
   };
  }).catch(() => { throw new Error('storage') });
 }

 async function post(path, body) {
  const response = await fetch('/api/' + path, {
   method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body),
   credentials:'omit', cache:'no-store', redirect:'error', signal:AbortSignal.timeout(20000)
  });
  const data = await response.json();
  if (response.ok) return data;
  if (response.status === 403 && data.error === 'owner approval required') throw new Error('pending');
  if (response.status === 403 && data.error === 'device access denied') throw new Error('denied');
  if (response.status === 401) throw new Error('proof');
  if (response.status === 410 || (path === 'claim' && response.status === 409)) throw new Error('invalid');
  throw new Error('unavailable');
 }

 let current;
 // Navigation back to the owner must invalidate pending guest responses.
 window.addEventListener('hashchange', () => {
  if (!isGuest()) current = null;
 });
 window.addEventListener('pageshow', event => {
  if (event.persisted && current) { current = null; render() }
 });

 function shell(content) {
  const back = location.protocol === 'https:' ? '' :
   `<a class="btn" href="#">${t('Owner console','Панель владельца')}</a>`;
  root.innerHTML = authShell(content + back);
 }
 const heading = (title, text) =>
  `<div class="stack tight" role="status"><h1>${title}</h1><p>${text}</p></div>`;
 const action = text => `<button id="device-action" class="primary" type="button">${icon('refresh')}${text}</button>`;

 function draw(view) {
  if (current !== view || !isGuest()) return;
  if (view.busy) return shell(heading(t('Please wait','Подождите'), view.submitted
   ? t('Sending your request…','Отправляем заявку…')
   : t('Checking access…','Проверяем доступ…')));
  if (view.phase === 'invalid' || view.phase === 'empty') {
   const invalid = view.phase === 'invalid';
   shell(heading(invalid ? t('Invitation unavailable','Приглашение недоступно') :
    t('No device registered','Устройство не зарегистрировано'), invalid ?
    t('The link is invalid, expired or already used. Ask the owner for a new one if needed.',
      'Ссылка неверна, истекла или уже использована. При необходимости попросите новую у владельца.') :
    t('Open the invitation link in this browser to request access.',
      'Откройте ссылку-приглашение в этом браузере, чтобы запросить доступ.')) +
    (invalid ? action(t('Check this device','Проверить это устройство')) : ''));
   if (invalid) $('#device-action').addEventListener('click', () => start(''));
   return;
  }
  if (view.phase === 'form') return enrollmentForm(view);

  const status = {
   pending:[t('Awaiting approval','Ожидает одобрения'),
    t('The owner must approve this device. Bookmark this page and check again in this browser.',
      'Владелец должен одобрить устройство. Сохраните страницу в закладках и проверьте позже в этом браузере.')],
   approved:[t('Device approved','Устройство одобрено'),
    t('This page shows profile details only. It does not start a VPN tunnel.',
      'Здесь показаны только данные профиля. Страница не запускает VPN-туннель.')],
   denied:[t('Access denied','Доступ закрыт'),
    t('The request may have been rejected or access revoked. Contact the owner.',
      'Заявка могла быть отклонена или доступ отозван. Обратитесь к владельцу.')],
   storage:[t('Storage unavailable','Хранилище недоступно'),
    t('Allow site data in this browser, then retry in this tab.',
      'Разрешите хранение данных сайта и повторите попытку в этой вкладке.')],
   proof:[t('Device verification failed','Не удалось подтвердить устройство'),
    t('Check the system clock. If the problem persists, contact the owner.',
      'Проверьте системное время. Если ошибка повторится, свяжитесь с владельцем.')],
   unsupported:[t('Browser support required','Обновите браузер'),
    t('Use a secure browser with Ed25519 and IndexedDB support.',
      'Нужен браузер с поддержкой Ed25519 и IndexedDB в защищённом контексте.')],
   unavailable:[t('Server unavailable','Сервер недоступен'),
    t('Check your connection and retry in this tab.','Проверьте соединение и повторите попытку в этой вкладке.')]
  };
  const d = view.device, p = view.grant;
  const details = d ? `<div class="item stack tight"><b>${esc(d.model)} · ${esc(d.os)}</b>
    <details><summary>${t('Device details','Об устройстве')}</summary>
     <small>${t('Device ID','ID устройства')} · ${esc(d.id)}</small></details>
    ${p ? `<div class="divider"></div>
     <div class="split">${t('Policy group','Группа маршрутов')}<b>${esc(p.policy_group)}</b></div>
     <div class="split">${t('Policy revision','Версия политики')}<b>${esc(p.policy_revision)}</b></div>` : ''}
    </div>` : '';
  const picker = view.devices?.length > 1 ? `<label>${t('Saved devices','Сохранённые устройства')}
    <select id="device-picker">${view.devices.map((item,i) =>
     `<option value="${i}" ${item.id === d.id ? 'selected' : ''}>${esc(item.model)} · ${esc(item.os)} · ${esc(dateTime(item.saved/1000))}</option>`).join('')}
    </select></label>` : '';
  shell(heading(...status[view.phase]) + picker + details +
   action(d ? t('Refresh status','Обновить статус') : t('Try again','Повторить')));
  $('#device-action').addEventListener('click', () => run(view));
  $('#device-picker')?.addEventListener('change', event => {
   view.device = view.devices[event.target.selectedIndex];
   run(view);
  });
 }

 function enrollmentForm(view) {
  shell(heading(t('Request device access','Запрос доступа'),
   t('The owner will see the device details and source IP. This single-use link expires ',
     'Владелец увидит данные устройства и IP-адрес. Одноразовая ссылка действует до ') +
   esc(dateTime(view.expires)) + '.') +
   `<form id="enroll" class="stack" autocomplete="off">
    <label>${t('Device model','Модель устройства')}
     <input name="model" value="${esc(view.model)}" placeholder="Pixel 9" maxlength="128" required></label>
    <label>${t('Operating system','Операционная система')}
     <input name="os" value="${esc(view.os)}" placeholder="Android 15" maxlength="128" required></label>
    <small>${t('Your device key stays in this browser. Clearing site data removes it.',
      'Ключ устройства останется в этом браузере. Очистка данных сайта удалит его.')}</small>
    <p class="error" role="alert"></p>
    <button class="primary" type="submit">${icon('shield')}${t('Request access','Запросить доступ')}</button>
   </form>`);
  const form = $('#enroll');
  form.addEventListener('input', event => { view[event.target.name] = event.target.value });
  form.addEventListener('submit', event => {
   event.preventDefault();
   const values = new FormData(form);
   view.model = values.get('model').trim();
   view.os = values.get('os').trim();
   if ([view.model, view.os].some(s => !s || encode(s).length > 128 || /\p{Cc}/u.test(s))) {
    form.querySelector('.error').textContent = t('Use 1–128 UTF-8 bytes per field without control characters.',
     'В каждом поле должно быть 1–128 байт UTF-8 без управляющих символов.');
    return;
   }
   view.submitted = true;
   run(view);
  });
 }

 async function run(view) {
  if (view.busy || view !== current) return;
  view.busy = true;
  view.grant = null;
  draw(view);
  try {
   if (!window.isSecureContext || !crypto.subtle || !crypto.randomUUID) {
    view.phase = 'unsupported';
   } else if (view.submitted) {
    // Retries reuse identical signed bytes if the server committed before a lost reply.
    view.attempt ??= await prepare(view.token, view.model, view.os);
    if (current !== view) return;
    if (!view.receipt) {
     const {id} = await post('claim', {token:view.token, claim:view.attempt.claim});
     view.token = '';
     view.receipt = {id, model:view.model, os:view.os, privateKey:view.attempt.privateKey, saved:Date.now()};
    }
    await storage('readwrite', store => store.put(view.receipt, view.receipt.id));
    view.device = view.receipt;
    view.receipt = view.attempt = null;
    view.submitted = false;
    view.phase = 'pending';
   } else if (view.token) {
    const preview = await post('preview', {token:view.token});
    view.expires = preview.expires_at;
    view.phase = 'form';
   } else {
    if (!view.device) {
     view.devices = await storage('readonly', store => store.getAll());
     view.device = view.devices.sort((a,b) => b.saved - a.saved)[0];
    }
    if (view.device) {
     view.grant = await profile(view.device);
     view.phase = 'approved';
    } else view.phase = 'empty';
   }
  } catch (error) {
   const known = ['pending','denied','proof','invalid','storage'];
   view.phase = known.includes(error.message) ? error.message :
    error.name === 'NotSupportedError' ? 'unsupported' : 'unavailable';
   if (view.phase === 'invalid') {
    view.token = '';
    view.attempt = null;
   }
  } finally {
   view.busy = false;
   draw(view);
  }
 }

 function start(token) {
  current = {token, model:'', os:''};
  if (token && !/^wmi_[A-Za-z0-9_-]{43}$/.test(token)) {
   current = {phase:'invalid'};
   return draw(current);
  }
  return run(current);
 }
 return function renderDevice() {
  if (location.hash.startsWith('#invite=')) {
   const fragment = location.hash.slice(1);
   history.replaceState(null, '', '#device');
   return start(new URLSearchParams(fragment).get('invite') || 'invalid');
  }
  if (current) return draw(current);
  return start('');
 };
})();

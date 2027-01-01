// The local tunnel and saved relay checks are independent of policy previews.
// Only public descriptors enter the view model. Never copy credentials into it.
const vpnPage=(()=>{
 let snapshot,flow,operation='',failure='',offline=false,stopping=false,poll,sequence=0;
 const visible=()=>session&&state&&page==='vpn'&&!isGuest();
 const paint=()=>{if(visible())render()};
 const locked=()=>offline||operation||snapshot?.busy||stopping;
 const disabled=condition=>condition?'disabled':'';
 const installation=id=>snapshot?.installations.find(item=>item.id===id);
 const endpoint=r=>esc(r.server)+':'+esc(r.port);
 const role=device=>device?t('Phone or Mac','Телефон или Mac'):t('This PC','Этот ПК');
 const canConnect=r=>!r.device&&snapshot.worker_available;
 const status=()=>({
  disconnected:t('VPN disconnected','VPN отключён'),connecting:t('Connecting…','Подключение…'),
  connected:t('VPN connected','VPN подключён'),disconnecting:t('Disconnecting…','Отключение…'),
  failed:t('Tunnel failed','Ошибка туннеля')
 });
 const progress=()=>({
  discover:t('Reading the SSH host key…','Получаем ключ SSH-сервера…'),
  install:t('Installing the relay and verifying TCP and UDP…','Устанавливаем сервер и проверяем TCP и UDP…'),
  remove:t('Removing the selected relay…','Удаляем выбранную службу…'),
  probe:t('Authenticating TCP and UDP…','Проверяем ключ по TCP и UDP…'),
  connect:t('Starting the tunnel. Check for a Windows prompt.','Запускаем туннель. Проверьте запрос Windows.'),
  export:t('Preparing the private profile…','Готовим приватный профиль…')
 });

 function reset(){
  clearTimeout(poll);sequence++;
  snapshot=flow=null;operation=failure='';offline=stopping=false;
 }
 function leave(){
  clearTimeout(poll);flow=null;
 }
 async function start(){
  reset();
  await refresh();
  return snapshot?.relay_available||snapshot?.active_id||snapshot?.installations.length;
 }
 function schedule(){
  clearTimeout(poll);
  const fast=locked()||['connecting','disconnecting'].includes(snapshot?.connection);
  poll=setTimeout(()=>{if(visible())refresh()},fast?1200:5000);
 }
 async function refresh(){
  const ticket=++sequence;
  try{
   const next=await api('vps');
   if(ticket!==sequence)return;
   const changed=offline||JSON.stringify(next)!==JSON.stringify(snapshot);
   snapshot=next;offline=false;
   if(changed)paint();
  }catch{
   if(ticket!==sequence)return;
   if(!offline){offline=true;paint()}
  }
  if(ticket===sequence)schedule();
 }

 function header(){
  const active=snapshot?.active_id,record=installation(active);
  const title=offline||!snapshot?t('Status unavailable','Статус недоступен'):status()[snapshot.connection];
  const connected=!offline&&snapshot?.connection==='connected';
  const detail=active?t('Keep the console open. Signing out leaves the tunnel running.','Оставьте консоль открытой. Выход из аккаунта не остановит туннель.'):
   t('Windows tunnel · Independent of the route simulator','Туннель Windows · Работает независимо от симулятора маршрутов');
  return `<header class="card pad lead row ${connected?'tunnel-on':''}">
   <div class="tile">${icon(connected?'shield':'device',26)}</div>
   <div class="grow stack tight"><h1 role="status">${title}</h1>
   <p>${record?`<b>${endpoint(record)}</b> · `:''}${detail}</p></div>
   ${ib('vpn-refresh',t('Refresh status','Обновить статус'),'refresh')}
   ${active?btn('vpn-disconnect',t('Disconnect','Отключить'),'','danger',active,
    disabled(stopping||snapshot.connection==='disconnecting')):''}
  </header>`;
 }
 function view(){
  const progressText=stopping?t('Waiting for the tunnel to stop…','Ожидаем остановки туннеля…'):
   progress()[operation]||(snapshot?.busy?t('Server operation in progress…','Выполняется операция на сервере…'):'');
  let body='';
  if(snapshot){
   const {relay_available,worker_available,active_id,installations}=snapshot;
   const available=relay_available&&!active_id;
   const setup=available&&(flow||!installations.length);
   if(!relay_available)body+=`<p>${t('This build cannot install relays. Open the packaged release to add a VPS.','Для установки на VPS откройте сборку со встроенной серверной программой.')}</p>`;
   if(!worker_available)body+=`<p>${t('This build cannot start a Windows tunnel. You can still manage servers and device profiles.','Эта сборка не запускает туннель Windows. Управление серверами и профилями доступно.')}</p>`;
   if((setup||flow?.remove)&&!active_id&&!operation){
    flow??=newFlow(!worker_available);
    body+=wizard();
   }else if(installations.length){
    body+=`<div class="split"><h2>${t('Your servers','Ваши серверы')}</h2>
     ${available?btn('vpn-add',t('Add server or device','Добавить сервер или устройство'),'plus','','',disabled(locked())):''}</div>
     ${active_id?`<p>${t('Disconnect before checking, adding or removing a relay.','Перед проверкой, установкой или удалением отключите туннель.')}</p>`:''}
     ${installations.map(card).join('')}`;
   }
  }
  return `<section class="stack vpn">${header()}
   ${progressText?`<div class="row work" role="status">${icon('refresh')}${progressText}</div>`:''}
   ${offline?`<p class="error" role="alert">${t('Cannot reach the console. Check its window before retrying.','Нет связи с консолью. Проверьте её окно перед повторной попыткой.')}</p>`:''}
   ${[...new Set([failure,snapshot?.error].filter(Boolean))].map(e=>`<p role="alert" class="error">${esc(e)}</p>`).join('')}
   ${body}</section>`;
 }
 function card(r){
  const ready=r.status==='ready',active=!!snapshot.active_id;
  const stateText=ready?t('TCP and UDP verified','TCP и UDP проверены'):
   r.status==='failed'?t('Check failed','Ошибка проверки'):t('Pending verification','Ожидает проверки');
  const action=(name,label,pic,style='',block=false)=>btn('vpn-'+name,label,pic,style,r.id,disabled(locked()||block));
  return `<article class="card pad stack" data-relay="${esc(r.id)}">
   <div class="split"><div class="row"><span class="tile">${icon(r.device?'link':'server')}</span>
    <div><h3>${endpoint(r)}</h3><p>${role(r.device)} · SSH ${esc(r.ssh_port)}</p></div></div>
    <span class="${ready?'badge':r.status==='failed'?'error':'muted'}">${stateText}</span></div>
   ${r.error?`<p class="error">${esc(r.error)}</p>`:''}
   <div class="split"><div class="row">
    ${ready&&canConnect(r)&&!active?action('connect',t('Connect','Подключить'),'shield','primary'):''}
    ${ready&&r.device?action('profile',t('Get profile','Получить профиль'),'down','primary'):''}
    ${!ready&&snapshot.relay_available?action('retry',t('Retry installation','Повторить установку'),'refresh','',active):''}
    ${action('probe',t('Check TCP and UDP','Проверить TCP и UDP'),'pulse','',active)}</div>
    ${action('remove',t('Remove','Удалить'),'','danger',active)}</div>
  </article>`;
 }
 function newFlow(device){
  const first=snapshot.installations[0];
  const server=first?.server||'',ssh_port=first?.ssh_port||22;
  let port=24465;
  while(port===ssh_port||snapshot.installations.some(r=>r.server===server&&r.port===port))port++;
  return {server,ssh_port,port,device,step:1};
 }
 function choice(action,value,label,selected){
  return btn('vpn-'+action,label,'','',value,`aria-pressed="${selected}" ${disabled(locked())}`);
 }
 function wizard(){
  const {step,remove,server,ssh_port,device,port,fingerprint,key}=flow;
  const title=remove?t('Remove relay','Удаление службы'):flow.id?t('Retry installation','Повторная установка'):
   device?t('Set up another device','Настройка устройства'):t('Connect your VPS','Подключите свой VPS');
  const labels=[t('Server','Сервер'),t('Identity','Проверка SSH'),remove?t('Removal','Удаление'):t('Installation','Установка')];
  const context=step===1?t('Use a dedicated Debian 12+ or Ubuntu 24.04+ x64 server with systemd and root SSH access.','Нужен отдельный сервер Debian 12+ или Ubuntu 24.04+ x64 с systemd и доступом root по SSH.'):
   `<b>${endpoint(flow)}</b><br>${role(device)} · SSH ${esc(ssh_port)}`;
  let content,submit;
  if(step===1){
   content=`<div class="switch">${choice('role','pc',role(false),!device)}${choice('role','device',role(true),device)}</div>
    ${device?`<p>${t('Use a separate port and key for each iPhone, Android device or Mac.','Для каждого iPhone, устройства Android или Mac нужен отдельный порт и ключ.')}</p>`:''}
    ${field('server',t('Public VPS IPv4 address','Публичный IPv4-адрес VPS'),server,'placeholder="203.0.113.10" maxlength="15" inputmode="decimal" spellcheck="false"')}
    <p>${t('Private and shared (CGNAT) addresses are unsupported.','Приватные адреса и адреса за CGNAT не поддерживаются.')}</p>
    <details ${flow.advanced?'open':''}><summary>${t('Ports','Порты')} · SSH <span id="ssh-value">${esc(ssh_port)}</span> · VPN <span id="relay-value">${esc(port)}</span></summary>
    <div class="cols">${num('ssh_port','SSH',ssh_port,65535)}${num('port','VPN · TCP + UDP',port,65535,1024)}</div></details>
    <p>${t('Allow inbound TCP and UDP on the VPN port. Waymesh leaves firewall rules unchanged.','Разрешите входящие TCP и UDP на порту VPN. Waymesh не меняет правила файрвола.')}</p>`;
   submit=t('Check SSH fingerprint','Получить отпечаток SSH');
  }else if(step===2){
   content=`<h3>${t('Verify the SSH host key','Сверьте ключ SSH-сервера')}</h3>
    <p>${t('Compare every character with the fingerprint in your VPS provider’s console. Stop if they differ.','Сверьте каждый символ с отпечатком в консоли провайдера VPS. При несовпадении остановитесь.')}</p>
    <code class="item pin">${esc(fingerprint)}</code>`;
   submit=t('Fingerprints match','Отпечатки совпадают');
  }else{
   content=`<div class="switch">${choice('method','password',t('Password','Пароль'),!key)}${choice('method','key',t('SSH key','SSH-ключ'),!!key)}</div>
    ${key?`<label>${t('Unencrypted private key for root','Приватный ключ root без пароля')}<textarea required rows="5" spellcheck="false" autocomplete="off" maxlength="65536" id="vps-secret"></textarea></label>`:
     `<label>${t('Root password','Пароль root')}<input type="password" id="vps-secret" required maxlength="4096" autocomplete="off"></label>`}
    <p>${t('Waymesh uses this login once and does not save it.','Waymesh использует эти данные один раз и не сохраняет их.')}</p>
    ${remove?`<label class="row error"><input type="checkbox" required>${t('Remove this service and invalidate all copies of its key.','Удалить эту службу и отозвать все копии её ключа.')}</label>`:
     canConnect(flow)?`<p>${t('After verification, approve the Windows prompt to start the tunnel.','После проверки разрешите запуск туннеля в окне Windows.')}</p>`:''}`;
   submit=remove?t('Remove relay','Удалить службу'):canConnect(flow)?t('Install & connect','Установить и подключить'):t('Install & verify','Установить и проверить');
  }
  return `<section class="card pad setup"><aside class="stack"><h2>${title}</h2><p>${context}</p>
   <ol class="steps stack muted">${labels.map((label,i)=>`<li class="row" ${i+1===step?'aria-current="step"':''}><span>${i+1<step?icon('check',14):i+1}</span>${label}</li>`).join('')}</ol></aside>
   <form class="stack" autocomplete="off" data-vps="${step}">${content}
    <button class="primary" ${disabled(locked())}>${remove&&step===3?'':icon(step===3?'lock':'arrow')}${submit}</button>
    ${step>1||snapshot.installations.length?btn('vpn-cancel',t('Cancel','Отмена'),'','ghost'):''}</form></section>`;
 }

 // Keep non-sensitive inputs through a change of language or a status refresh.
 document.addEventListener('input',event=>{
  const field=event.target;
  if(!flow||!field.closest('form[data-vps="1"]'))return;
  if(['server','port','ssh_port'].includes(field.name)){
   flow[field.name]=field.value;
   $('#ssh-value').textContent=flow.ssh_port;
   $('#relay-value').textContent=flow.port;
   flow.advanced=field.form.querySelector('details').open;
  }
 });

 function profile(r){
  dialog(t('Private device profile','Приватный профиль устройства'),'vps-profile',`
   <h3>${endpoint(r)}</h3>
   <p>${t('Import the .waymesh file into Waymesh on one device only. Use a separate installation for each device. Downloading again gives you the same key.','Импортируйте файл .waymesh в Waymesh только на одном устройстве. Для каждого устройства нужна отдельная установка. При повторном скачивании ключ останется тем же.')}</p>
   <p class="error">${t('The file contains a secret key. Transfer it privately and delete temporary copies. Remove this relay to revoke the key.','В файле есть секретный ключ. Передайте его по защищённому каналу и удалите временные копии. Для отзыва ключа удалите эту службу.')}</p>`,
   '',btn('close',t('Cancel','Отмена'),'','ghost')+btn('vpn-download',t('Download private file','Скачать приватный файл'),'down','primary',r.id));
 }
 async function download(r){
  const raw=await api('vps/export',{id:r.id});
  if(!visible())return;
  try{
   if(raw.format!=='waymesh-client/v1'||raw.server!==r.server||raw.port!==r.port)throw Error();
   const {format,server,port,key}=raw;
   if(typeof key!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(key))throw Error();
   const link=document.createElement('a');
   const url=URL.createObjectURL(new Blob([JSON.stringify({format,server,port,key})],{type:'application/json'}));
   link.download=`waymesh-${port}.waymesh`;
   link.href=url;
   try{link.click()}finally{URL.revokeObjectURL(url)}
  }catch{throw Error(t('Cannot prepare this private profile.','Не удалось подготовить профиль.'))}
 }

 // Long operations must never make the entire console inert. In particular,
 // the owner can request shutdown while Windows is waiting for elevation.
 async function run(name,job){
  const epoch=ownerEpoch;
  if(name==='disconnect')stopping=true;else operation=name;
  failure='';paint();schedule();
  try{
   await job();
  }catch(error){
   if(epoch===ownerEpoch){
    failure=(error.status||error.name==='Error')?error.message:
     t('Request interrupted. Check status before retrying.','Запрос прерван. Перед повтором проверьте состояние.');
   }
  }finally{
   if(epoch===ownerEpoch){
    if(name==='disconnect')stopping=false;else operation='';
    await refresh();
    if(epoch===ownerEpoch)paint();
   }
  }
 }
 function discover(target){
  const {server,ssh_port,port,device,id,remove}=target;
  const pinned=target.fingerprint||snapshot.installations.find(r=>r.server===server&&r.ssh_port===ssh_port)?.fingerprint;
  const previous=flow;
  run('discover',async()=>{
   const {fingerprint}=await api('vps/discover',{server,ssh_port});
   if(!visible()||previous!==flow)return;
   if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)||pinned&&pinned!==fingerprint)
    throw Error(t('SSH host key changed or invalid. Stop and verify the VPS with your provider.','Ключ SSH изменился или некорректен. Остановитесь и проверьте VPS у провайдера.'));
   flow={server,ssh_port,port,device,id,remove,fingerprint,step:2};
  });
 }
 function submit(form){
  if(!visible()||locked()||snapshot.active_id||!flow||+form.dataset.vps!==flow.step)return;
  failure='';
  if(flow.step===1){
   const server=flow.server.trim(),ssh_port=+flow.ssh_port,port=+flow.port;
   const octets=server.split('.');
   if(octets.length!==4||octets.some(x=>!/^(0|[1-9]\d{0,2})$/.test(x)||+x>255))
    failure=t('Enter a valid IPv4 address.','Введите корректный IPv4-адрес.');
   else if(port===ssh_port||snapshot.installations.some(r=>r.server===server&&r.port===port))
    failure=t('Choose an unused VPN port different from SSH.','Выберите свободный порт VPN, отличный от SSH.');
   if(failure){flow.advanced=true;paint();return}
   return discover({server,ssh_port,port,device:flow.device});
  }
  if(flow.step===2){
   flow.step=3;paint();$('#vps-secret')?.focus();return;
  }
  const {server,ssh_port,port,device,fingerprint,id,remove,key}=flow;
  const connect=!remove&&canConnect(flow);
  const target=remove?{id,fingerprint}:{server,ssh_port,port,device,fingerprint};
  const field=$('#vps-secret');
  target[key?'private_key':'password']=field.value;
  field.value='';flow=null;
  const name=remove?'remove':'install';
  run(name,async()=>{
   const request=api('vps/'+name,target);
   delete target.password;delete target.private_key;
   const result=await request;
   if(connect&&result.id){
    operation='connect';paint();
    await api('vps/connect',{id:result.id});
   }
  });
 }
 function action(name,id){
  if(!visible())return;
  if(name==='vpn-refresh')return void refresh();
  if(name==='vpn-disconnect'&&snapshot?.active_id===id&&!stopping)
   return void run('disconnect',()=>api('vps/disconnect',{id}));
  if(name==='vpn-cancel'){flow=null;failure='';paint();return}
  if(locked()||!snapshot)return;
  const r=installation(id);
  switch(name){
   case 'vpn-add':flow=newFlow(true);break;
   case 'vpn-role':flow.device=id==='device';break;
   case 'vpn-method':flow.key=id==='key';break;
   case 'vpn-profile':if(r?.device&&r.status==='ready')profile(r);return;
   case 'vpn-download':{
    if(!r?.device||r.status!=='ready')return;
    closeModal();run('export',()=>download(r));return;
   }
   case 'vpn-retry':case 'vpn-remove':
    if(r&&!snapshot.active_id)discover({...r,remove:name==='vpn-remove'});
    return;
   case 'vpn-probe':
    if(r&&!snapshot.active_id)run('probe',async()=>{
     await api('vps/probe',{id});
     if(visible())notify(t('TCP and UDP authenticated.','Проверка TCP и UDP пройдена.'));
    });
    return;
   case 'vpn-connect':
    if(r&&canConnect(r)&&r.status==='ready'&&!snapshot.active_id)run('connect',()=>api('vps/connect',{id}));
    return;
  }
  failure='';paint();
 }
 return {start,reset,leave,refresh,view,submit,action};
})();

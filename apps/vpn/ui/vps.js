// The local tunnel and saved relay checks are independent of policy previews.
// Only public descriptors enter the view model. Never copy credentials into it.
const vpnPage=(()=>{
 let snapshot,flow,operation='',failure='',offline=false,stopping=false,poll,sequence=0;
 let query='',filter='all',offset=0,outcome,checking;
 let members=[],mode='quality',eventNotice='';
 const poolLimit=6;
 const pageSize=8;
 const methods=['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305'];
 const names=['AES-256-GCM','AES-128-GCM','ChaCha20-Poly1305'];
 const method=r=>r.method??methods[0];
 const cipher=r=>names[methods.indexOf(method(r))]||esc(method(r));
 const visible=()=>session&&state&&page==='vpn'&&!isGuest();
 // Health checks update even while the owner is reading the event log or
 // searching saved channels. Preserve keyboard focus across those renders.
 function paint(){
  if(!visible())return;
  const field=document.activeElement,log=$('#vpn-events');
  const scroll=log?.querySelector('ol').scrollTop;
  render();
  if(log?.open&&$('#vpn-events')){
   $('#vpn-events').open=true;
   $('#vpn-events ol').scrollTop=scroll;
  }
  const {action,value}=field.dataset;
  const next=field.id?document.getElementById(field.id):action?
   $(`[data-action="${CSS.escape(action)}"][data-value="${CSS.escape(value)}"]`):null;
  next?.focus({preventScroll:true});
  if(next?.type==='search')next.setSelectionRange(field.selectionStart,field.selectionEnd);
 }
 const locked=()=>offline||operation||snapshot?.busy||stopping;
 const disabled=condition=>condition?'disabled':'';
 const installation=id=>snapshot?.installations.find(item=>item.id===id);
 const endpoint=r=>esc(r.server)+':'+esc(r.port);
 const role=device=>device?t('Phone or Mac','Телефон или Mac'):t('This PC','Этот ПК');
 const canConnect=r=>!r.device&&snapshot.worker_available;
 const eligible=r=>r?.device===false&&r.status==='ready'&&snapshot.worker_available;
 // The session handle is stable. Only the worker identifies the live path.
 const currentId=()=>offline||snapshot?.connection!=='connected'?null:
  snapshot.pool?snapshot.pool.active_id:snapshot.active_id;
 const status=()=>({
  disconnected:t('VPN disconnected','VPN отключён'),connecting:t('Connecting…','Подключение…'),
  connected:t('VPN connected','VPN подключён'),disconnecting:t('Disconnecting…','Отключение…'),
  outage:t('Waiting for VPN recovery','Ожидаем восстановления VPN'),
  failed:t('Tunnel failed','Ошибка туннеля')
 });
 const progress=()=>({
  discover:t('Reading the SSH host key…','Получаем ключ SSH-сервера…'),
  batch:t('Installing and checking each channel…','Устанавливаем и проверяем каждый канал…'),
  all:t('Checking all channels…','Проверяем все каналы…'),
  install:t('Installing the relay and verifying TCP and UDP…','Устанавливаем сервер и проверяем TCP и UDP…'),
  remove:t('Removing the selected relay…','Удаляем выбранную службу…'),
  probe:t('Authenticating TCP and UDP…','Проверяем ключ по TCP и UDP…'),
  connect:t('Starting the tunnel. Check for a Windows prompt.','Запускаем туннель. Проверьте запрос Windows.'),
  export:t('Preparing the private profile…','Готовим приватный профиль…')
 });

 function reset(){
  clearTimeout(poll);sequence++;
  query='';filter='all';offset=0;outcome=checking=null;
  members=[];mode='quality';clearEventNotice();
  snapshot=flow=null;operation=failure='';offline=stopping=false;
 }
 function leave(){
  clearTimeout(poll);flow=checking=null;clearEventNotice();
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
   // Preserve the last disconnect handle if the status response is incomplete.
   if(!Array.isArray(next?.installations)||!Object.hasOwn(status(),next.connection)||
    next.pool&&(!Array.isArray(next.pool.channels)||!Array.isArray(next.pool.history)))throw Error();
   const changed=offline||JSON.stringify(next)!==JSON.stringify(snapshot);
   const previous=snapshot?.pool?.history[0];
   snapshot=next;offline=false;
   members=members.filter(id=>eligible(installation(id)));
   const event=next.pool?.history[0];
   if(visible()&&event&&eventReason(event)!=='selected'&&JSON.stringify(event)!==JSON.stringify(previous)){
    eventNotice=eventLabel(eventReason(event));
    notify(eventNotice);
   }
   if(changed)paint();
  }catch{
   if(ticket!==sequence)return;
   if(!offline){offline=true;paint()}
  }
  if(ticket===sequence)schedule();
 }

 function header(){
  const active=snapshot?.active_id,record=installation(currentId());
  const title=offline||!snapshot?t('Status unavailable','Статус недоступен'):status()[snapshot.connection];
  const connected=!offline&&snapshot?.connection==='connected',outage=!offline&&snapshot?.connection==='outage';
  const detail=active?t('Keep the console open. Signing out leaves the tunnel running.','Оставьте консоль открытой. Выход из аккаунта не остановит туннель.'):
   t('Windows tunnel · Independent of the route simulator','Туннель Windows · Работает независимо от симулятора маршрутов');
  const wait=snapshot?.pool?.history[0]?.reason==='stale'?
   t('The worker has stopped reporting. Waiting for fresh status.','Нет свежих данных от туннеля. Ожидаем обновления статуса.'):
   snapshot?.pool?t('All channels are down. Retrying automatically.','Все каналы недоступны. Проверяем их повторно.'):
   t('Channel unavailable or status overdue. Waiting for an update.','Канал недоступен или статус устарел. Ожидаем обновления.');
  return `<header class="card pad lead row ${connected?'tunnel-on':outage?'tunnel-wait':''}">
   <div class="tile">${icon(connected?'shield':outage?'pulse':'device',26)}</div>
   <div class="grow stack tight"><h1 role="status">${title}</h1>
   ${outage?`<p class="error" role="alert">${wait} ${t('Tunnel restrictions remain until you disconnect.','Ограничения туннеля действуют до отключения VPN.')}</p>`:
    `<p>${record?`<b>${endpoint(record)}</b> · `:''}${detail}</p>`}</div>
   ${ib('vpn-refresh',t('Refresh status','Обновить статус'),'refresh')}
   ${active?btn('vpn-disconnect',t('Disconnect','Отключить'),'','danger',active,
    disabled(stopping||snapshot.connection==='disconnecting')):''}
  </header>`;
 }
 function clearEventNotice(){
  if(eventNotice&&$('#notice').textContent===eventNotice)$('#notice').textContent='';
  eventNotice='';
 }
 function view(){
  // Keep the brief announcement in the selected locale across a re-render.
  const latest=snapshot?.pool?.history[0];
  if(!latest||offline||snapshot.connection==='disconnecting')clearEventNotice();
  else if(eventNotice&&$('#notice').textContent===eventNotice){
   const label=eventLabel(eventReason(latest));
   if(label!==eventNotice)$('#notice').textContent=eventNotice=label;
  }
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
    if(snapshot.pool)body+=livePool(snapshot.pool);
    else if(!active_id&&worker_available)body+=poolSetup(installations.filter(eligible));
    body+=channelList();
   }
  }
  return `<section class="stack vpn">${header()}
   ${progressText?`<div class="row work" role="status">${icon('refresh')}${progressText}
    ${checking?`${checking.done}/${checking.total} ${btn('vpn-stop',t('Stop after this check','Остановить после проверки'))}`:''}</div>`:''}
   ${offline?`<p class="error" role="alert">${t('Cannot reach the console. Check its window before retrying.','Нет связи с консолью. Проверьте её окно перед повторной попыткой.')}</p>`:''}
   ${[...new Set([failure,snapshot?.error].filter(Boolean))].map(e=>`<p role="alert" class="error">${esc(e)}</p>`).join('')}
   ${results()}${body}</section>`;
 }

 function modeNames(){
  return {
   quality:t('Quality','Качество'),priority:t('Priority','Приоритет'),round_robin:t('Rotation','Ротация')
  };
 }
 function changeNote(){
  return t('Only new connections switch channels. Existing ones may break.',
   'На другой канал переходят только новые соединения. Текущие могут оборваться.');
 }
 function poolSetup(choices){
  if(choices.length<2)return '';
  const remaining=choices.filter(r=>!members.includes(r.id));
  const selected=members.map(installation);
  const full=members.length===poolLimit;
  const hint={
   quality:t('Switch when a channel stays at least 20 ms and 20% faster for three checks.',
    'Переключаться после трёх проверок подряд с выигрышем от 20 мс и 20% по времени отклика.'),
   priority:t('Use the first available channel in this list. Return to a higher one after three successful checks.',
    'Выбирать первый доступный канал сверху вниз. Возвращаться к более приоритетному после трёх успешных проверок.'),
   round_robin:t('Rotate through available channels at intervals of at least 60 seconds. Failures trigger an earlier switch.',
    'Менять доступные каналы по очереди не чаще раза в 60 секунд. При отказе переключаться раньше.')
  };
  const sameHost=selected.length>1&&selected.every(r=>selected[0].server===r.server);
  const add=full?t('Limit reached','Достигнут лимит'):remaining.length?
   t('Add a verified channel','Добавить проверенный канал'):t('All eligible channels added','Все подходящие каналы добавлены');
  return `<section class="card boardtop stack pool" aria-labelledby="pool-heading">
   <div class="split">
    <h2 class="row" id="pool-heading">${icon('mesh',21)}${t('Channel pool','Пул каналов')} <span class="counter" role="status">${members.length} / ${poolLimit}</span></h2>
    <div class="switch" role="group" aria-label="${t('Switching mode','Режим переключения')}">
     ${Object.entries(modeNames()).map(([value,label])=>choice('pool-mode',value,label,mode===value)).join('')}
    </div>
   </div>
   <div class="pool-setup">
    <div class="stack tight">
     <label>${t('Choose 2–6 channels for this PC','Выберите 2–6 каналов для этого ПК')}
      <select id="vpn-pool-add" ${disabled(locked()||full||!remaining.length)}>
       <option value="">${add}</option>
       ${remaining.map(r=>`<option value="${esc(r.id)}">${endpoint(r)} · ${cipher(r)}</option>`).join('')}
      </select>
     </label>
     ${selected.map((r,i)=>{
      const name=' '+r.server+':'+r.port;
      return `<div class="pool-member row" data-member="${esc(r.id)}">
       <span class="counter">${i+1}</span><b class="grow">${endpoint(r)}</b>
       <small>${cipher(r)}</small>
       ${ib('vpn-pool-up',t('Move up','Переместить выше')+name,'up',r.id,locked()||i===0)}
       ${ib('vpn-pool-down',t('Move down','Переместить ниже')+name,'down',r.id,locked()||i===members.length-1)}
       ${ib('vpn-pool-drop',t('Remove from pool','Убрать из пула')+name,'close',r.id,locked())}
      </div>`;
     }).join('')}
     ${sameHost?`<small>${t('All channels share one VPS. Add another VPS to cover a host failure.',
      'Все каналы на одном VPS. Для защиты от сбоя сервера добавьте другой VPS.')}</small>`:''}
    </div>
    <div class="stack tight">
     <b role="status">${hint[mode]}</b>
     <p>${changeNote()}</p>
     <div class="split">
      <small>${t('Approve the Windows prompt to start.','Подтвердите запуск в окне Windows.')}</small>
      ${btn('vpn-pool-connect',t('Connect pool','Подключить пул'),'shield','primary','',disabled(locked()||members.length<2))}
     </div>
    </div>
   </div>
  </section>`;
 }
 function eventReason(event){
  return event.reason==='selected'&&snapshot.pool.mode==='priority'&&event.to_id!==snapshot.active_id?
   'backup':event.reason;
 }
 function eventLabel(reason){
  return ({
   selected:t('Channel selected','Канал выбран'),
   backup:t('Started on a backup','Подключён резервный канал'),
   failover:t('Switched to a backup','Переход на резервный канал'),
   quality:t('Switched to a faster channel','Переход на более быстрый канал'),
   priority:t('Returned to a higher priority','Возврат к приоритетному каналу'),
   round_robin:t('Scheduled rotation','Плановая ротация'),
   outage:t('All channels down','Все каналы недоступны'),
   recovered:t('VPN recovered','VPN восстановлен'),
   degraded:t('Backup lost','Потерян резервный канал'),
   restored:t('Backup restored','Резервный канал восстановлен'),
   stale:t('Status overdue','Статус устарел')
  })[reason]||t('Status changed','Статус изменился');
 }
 function eventRow(event){
  const {at,from_id,to_id}=event,reason=eventReason(event);
  const lost=['outage','degraded','stale'].includes(reason);
  const route=from_id===to_id&&reason!=='selected'?[]:[from_id,to_id].map(installation).filter(Boolean);
  return `<div class="row">
   <b class="row ${lost?'error':'accent'}">${icon(lost?'pulse':'refresh',16)}${eventLabel(reason)}</b>
   <span class="grow">${route.map(endpoint).join(' → ')}</span>
   <small>${at==null?'':esc(dateTime(at))}</small>
  </div>`;
 }
 function poolState(channel){
  if(offline||snapshot.connection==='disconnecting')return '';
  if(channel.healthy==null)return `<span class="muted">${snapshot.connection==='connecting'?
   t('Checking…','Проверяем…'):t('No recent data','Нет свежих данных')}</span>`;
  if(!channel.healthy)return `<b class="error">${t('Unavailable','Недоступен')}</b>`;
  return channel.id===currentId()?`<b class="accent">${t('Active','Активный')}</b>`:
   `<b>${t('Standby','В резерве')}</b>`;
 }
 function livePool(pool){
  const {channels,switches,latency_ms,checked_at,history}=pool;
  const known=!offline&&channels.every(c=>c.healthy!=null)&&snapshot.connection!=='disconnecting';
  return `<section class="card boardtop stack pool" aria-labelledby="pool-heading">
   <div class="split">
    <h2 class="row" id="pool-heading">${icon('mesh',21)}${t('Channel pool','Пул каналов')} · ${modeNames()[pool.mode]}</h2>
    <div class="row">${known?`<span>${t('Available','Доступно')} <b>${channels.filter(c=>c.healthy).length} / ${channels.length}</b></span>`:''}
     <span>${t('Switches','Переключений')} <b>${esc(switches)}</b></span></div>
   </div>
   <div class="pool-paths">${channels.map((c,i)=>{
    const r=installation(c.id),active=c.id===currentId();
    return `<div class="stack tight pool-path ${active?'live':''}" data-path="${esc(c.id)}">
     <div class="row"><span class="counter">${i+1}</span><b>${r?endpoint(r):'—'}</b></div>
     <div class="split">${poolState(c)}
      ${active&&latency_ms!=null?`<span class="row accent">${icon('pulse',15)} TCP + UDP · ${esc(latency_ms)} ${t('ms','мс')}</span>`:''}
     </div>
    </div>`;
   }).join('')}</div>
   ${!offline&&snapshot.connection!=='disconnecting'&&history.length?`<div class="pool-event" role="status">${eventRow(history[0])}</div>`:''}
   <div class="split">
    ${history.length?`<details id="vpn-events"><summary id="vpn-events-title">${t('Event log','История событий')} · ${history.length}</summary>
     <ol>${history.map(event=>`<li>${eventRow(event)}</li>`).join('')}</ol></details>`:''}
    ${checked_at==null?'':`<small>${t('Last report','Последний отчёт')} · ${esc(dateTime(checked_at))}</small>`}
   </div>
   <small>${changeNote()}</small>
  </section>`;
 }
 function verification(r){
  const summary=r.removal_pending?`<b class="error">${t('Removal unconfirmed','Удаление не подтверждено')}</b>`:
   r.status==='ready'?`<span class="badge">${icon('check',14)}${t('TCP and UDP verified','TCP и UDP проверены')}</span>`:
   r.status==='failed'?`<b class="error">${t('Check failed','Ошибка проверки')}</b>`:
   `<span class="muted">${t('Pending verification','Ожидает проверки')}</span>`;
  const duration=r.probe_ms==null?'':`${esc(r.probe_ms)} ${t('ms','мс')} · `;
  return `<div class="stack tight">${summary}
   ${r.probed_at?`<small>${duration}${esc(dateTime(r.probed_at))}</small>`:''}
   ${r.error?`<p class="error">${esc(r.error)}</p>`:''}</div>`;
 }
 function card(r){
  const ready=r.status==='ready',active=!!snapshot.active_id,current=r.id===currentId();
  const member=snapshot.pool?.channels.find(c=>c.id===r.id);
  const outage=!offline&&r.id===snapshot.active_id&&snapshot.connection==='outage';
  const action=(name,label,pic,style='',block=false)=>btn('vpn-'+name,label,pic,style,r.id,disabled(locked()||block));
  return `<article class="relay ${current?'current':''}" data-relay="${esc(r.id)}">
   <div class="stack tight"><h3>${endpoint(r)}</h3><small>${role(r.device)} · SSH ${esc(r.ssh_port)}</small>
    ${snapshot.relay_available?action('another',t('Add to this VPS','Добавить на этот VPS'),'plus','more',active):''}</div>
   <div class="stack tight"><b>Shadowsocks 2022</b><span>${cipher(r)}</span><small>TCP + UDP</small></div>
   <div class="stack tight">${member?poolState(member):outage?
    `<b class="error">${status().outage}</b>`:
    (current?`<b class="accent">${status()[snapshot.connection]}</b>`:'')+verification(r)}</div>
   <div class="row actions">
    ${ready&&canConnect(r)&&!active?action('connect',t('Connect','Подключить'),'shield','primary'):''}
    ${ready&&r.device&&methods.includes(method(r))?action('profile',t('Get profile','Получить профиль'),'down','primary'):''}
    ${!ready&&!r.removal_pending&&snapshot.relay_available?action('retry',t('Retry installation','Повторить установку'),'refresh','',active):''}
    ${action('probe',t('Check','Проверить'),'pulse','',active)}
    ${action('remove',t('Remove','Удалить'),'','danger',active)}
   </div>
  </article>`;
 }
 function channelList(){
  const {installations,active_id,relay_available}=snapshot;
  const ready=installations.filter(r=>r.status==='ready').length;
  const filters={
   all:t('All channels','Все каналы'),ready:t('Verified','Проверены'),failed:t('Failed','С ошибками'),
   pending:t('Pending','Ожидают проверки'),pc:role(false),device:role(true)
  };
  const search=t('Search by server, port or cipher','Поиск по серверу, порту или шифру');
  const servers=new Set(installations.map(r=>r.server)).size;
  return `<div class="split">
   <div class="stack tight"><h2>${t('Channels','Каналы')} <span class="counter">${installations.length}</span></h2>
    <p>${snapshot.pool?t('Verified at setup or last check','Проверены при установке или вручную'):t('Verified','Проверено')} ${ready} / ${installations.length} · VPS ${servers}</p></div>
   <div class="row">
    ${btn('vpn-all',t('Check all','Проверить все')+` (${installations.length})`,'pulse','','',disabled(locked()||active_id))}
    ${relay_available?btn('vpn-advanced',t('Advanced setup','Расширенная настройка'),'server','','',disabled(locked()||active_id)):''}
    ${relay_available?btn('vpn-add',t('Add server or device','Добавить сервер или устройство'),'plus','primary','',disabled(locked()||active_id)):''}
   </div></div>
   ${active_id?`<p>${t('Disconnect before checking, adding or removing a relay.','Перед проверкой, установкой или удалением отключите туннель.')}</p>`:''}
   <section class="card relays">
    <div class="boardtop toolbar">
     <input type="search" id="vpn-search" aria-label="${search}" placeholder="${search}" value="${esc(query)}" autocomplete="off" maxlength="80">
     <select id="vpn-filter" aria-label="${t('Filter channels','Фильтр каналов')}">
      ${Object.entries(filters).map(([id,label])=>`<option value="${id}" ${filter===id?'selected':''}>${label}</option>`).join('')}
     </select>
    </div>
    <div id="vpn-rows">${rows()}</div>
   </section>
   <small>${t('Times show the duration of the last combined authenticated TCP and UDP check.','Длительность указана для последней общей проверки TCP и UDP с аутентификацией.')}</small>`;
 }
 function rows(){
  const term=query.trim().toLowerCase();
  const matches=snapshot.installations.filter(r=>
   (filter==='all'||filter===r.status||filter===(r.device?'device':'pc'))&&
   [r.server+':'+r.port,method(r),cipher(r)].join(' ').toLowerCase().includes(term));
  const size=pageSize;
  offset=Math.min(offset,Math.max(0,Math.floor((matches.length-1)/size)*size));
  const selected=matches.slice(offset,offset+size);
  return `${selected.map(card).join('')||`<p class="pad">${t('No matching channels.','Каналов по этому запросу нет.')}</p>`}
   <div class="split pager"><small role="status">${selected.length?offset+1:0}–${offset+selected.length} ${t('of','из')} ${matches.length}</small>
    ${matches.length>size?`<div class="row">
     ${btn('vpn-page',t('Previous','Назад'),'','',offset-size,disabled(offset===0))}
     ${btn('vpn-page',t('Next','Далее'),'arrow','',offset+size,disabled(offset+size>=matches.length))}</div>`:''}
   </div>`;
 }
 function results(){
  if(!outcome)return '';
  const count=outcome.results.filter(r=>r.status==='ready').length;
  return `<section class="card boardtop stack">
   <div class="split"><h2>${t('Setup results','Результаты установки')} · ${esc(outcome.server)}</h2>
    ${ib('vpn-dismiss',t('Dismiss','Закрыть'),'close')}</div>
   <details open><summary>${t('Verified','Проверено')} ${count} / ${outcome.results.length}</summary>
    <div class="stack outcomes">${outcome.results.map(r=>`<div class="split">
     <b>${esc(r.port)} · ${cipher(r)}</b>${verification(r)}</div>`).join('')}</div>
   </details>
  </section>`;
 }

 function nextPort(server,ssh,channels=[],start=24465){
  const taken=new Set([+ssh,...channels.map(c=>+c.port),
   ...snapshot.installations.filter(r=>r.server===server.trim()).map(r=>r.port)]);
  for(let i=0;i<64512;i++){
   const port=1024+(start-1024+i)%64512;
   if(!taken.has(port))return port;
  }
  return '';
 }
 function newFlow(device,first=snapshot.installations[0],advanced=false){
  const server=first?.server||'',ssh_port=first?.ssh_port||22;
  const port=nextPort(server,ssh_port);
  return {server,ssh_port,port,device,step:1,advanced,channels:[{port,method:methods[0]}]};
 }
 function choice(action,value,label,selected){
  return btn('vpn-'+action,label,'','',value,`aria-pressed="${selected}" ${disabled(locked())}`);
 }

 function addChannel(){
  const {channels,server,ssh_port}=flow;
  const last=Number(channels.at(-1)?.port);
  const start=Number.isInteger(last)&&last>=1024&&last<=65535?last+1:24465;
  const port=nextPort(server,ssh_port,channels,start);
  channels.push({port,method:methods[channels.length%methods.length]});
 }
 function cipherOptions(selected){
  return methods.map((value,j)=>`<option value="${value}" ${value===selected?'selected':''}>${names[j]}</option>`).join('');
 }
 function plan(){
  const {channels,ssh_port}=flow;
  return `<section class="stack item plan">
   <h3>Shadowsocks 2022 · TCP + UDP</h3>
   <p>${t('Choose up to 16 ports. Each channel has its own service and key.','Выберите до 16 портов. У каждого канала своя служба и ключ.')}</p>
   ${num('ssh_port','SSH',ssh_port,65535)}
   <div class="switch">${[1,3,6,12].map(n=>choice('preset',n,n===3?t('All 3 ciphers','Все 3 шифра'):String(n),
    n===channels.length&&channels.every((c,i)=>c.method===methods[i%methods.length]))).join('')}</div>
   ${channels.map((c,i)=>`<div class="plan-line" data-plan="${i}">
    ${num('port',t('Port','Порт')+` ${i+1}`,c.port,65535,1024)}
    <label>${t('Cipher','Шифр')} ${i+1}<select name="cipher">
     ${cipherOptions(c.method)}
    </select></label>
    ${ib('vpn-drop',t('Remove row','Убрать строку')+` ${i+1}`,'close',i,channels.length===1)}
   </div>`).join('')}
   ${btn('vpn-append',t('Add channel','Добавить канал')+` · ${channels.length}/16`,'plus','','',disabled(channels.length>=16))}
  </section>`;
 }
 function ports(){
  const {advanced,device,port,ssh_port}=flow;
  if(!device&&advanced)return plan();
  const inputs=`<div class="cols">${num('ssh_port','SSH',ssh_port,65535)}${num('port','VPN · TCP + UDP',port,65535,1024)}</div>`;
  if(device&&advanced)return `<section class="stack item plan">
   <h3>Shadowsocks 2022 · TCP + UDP</h3>${inputs}
   <label>${t('Cipher','Шифр')}<select name="deviceCipher">${cipherOptions(flow.deviceCipher)}</select></label>
  </section>`;
  return `<details ${flow.expanded?'open':''}><summary>${t('Ports','Порты')} · SSH <span id="ssh-value">${esc(ssh_port)}</span> · VPN <span id="relay-value">${esc(port)}</span></summary>${inputs}</details>`;
 }
 function preview(){
  const {channels,remove}=flow;
  return `<div class="stack tight item">
   <b>${remove?t('Services to remove','Служб к удалению'):t('Services to install','Служб к установке')} · ${channels.length}</b>
   <small>Shadowsocks 2022 · TCP + UDP</small>
   ${channels.map(r=>`<div class="split"><b>${esc(r.port)}</b><span>${cipher(r)}</span></div>`).join('')}
  </div>`;
 }

 function wizard(){
  const {step,remove,server,ssh_port,device,fingerprint,key,batch,advanced}=flow;
  const title=remove?t('Remove relay','Удаление службы'):flow.id?t('Retry installation','Повторная установка'):
   device?t('Set up another device','Настройка устройства'):(batch||advanced)?t('Set up channels','Настройка каналов'):t('Connect your VPS','Подключите свой VPS');
  const labels=[t('Server','Сервер'),t('Identity','Проверка SSH'),remove?t('Removal','Удаление'):t('Installation','Установка')];
  const context=step===1?t('Use a dedicated Debian 12+ or Ubuntu 24.04+ x64 server with systemd and root SSH access.','Нужен отдельный сервер Debian 12+ или Ubuntu 24.04+ x64 с systemd и доступом root по SSH.'):
   `<b>${esc(server)}</b><br>${role(device)} · SSH ${esc(ssh_port)}`;
  let content,submit;
  if(step===1){
   content=`<div class="switch">${choice('role','pc',role(false),!device)}${choice('role','device',role(true),device)}</div>
    ${device?`<p>${t('Use a separate port and key for each iPhone, Android device or Mac.','Для каждого iPhone, устройства Android или Mac нужен отдельный порт и ключ.')}</p>`:''}
    ${field('server',t('Public VPS IPv4 address','Публичный IPv4-адрес VPS'),server,'placeholder="203.0.113.10" maxlength="15" inputmode="decimal" spellcheck="false"')}
    <p>${t('Private and shared (CGNAT) addresses are unsupported.','Приватные адреса и адреса за CGNAT не поддерживаются.')}</p>
    <div class="switch">${choice('mode','simple',t('Simple','Обычная'),!advanced)}${choice('mode','advanced',t('Advanced settings','Расширенные настройки'),advanced)}</div>
    ${ports()}
    <p>${t('Allow inbound TCP and UDP on each VPN port. Waymesh leaves firewall rules unchanged.','Разрешите входящие TCP и UDP на каждом порту VPN. Waymesh не меняет правила файрвола.')}</p>`;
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
    <p>${t('Waymesh uses this login only for this operation and does not save it.','Waymesh использует эти данные только для этой операции и не сохраняет их.')}</p>
    ${remove?`<label class="row error"><input type="checkbox" required>${t('Remove this service and invalidate all copies of its key.','Удалить эту службу и отозвать все копии её ключа.')}</label>`:
     batch&&canConnect(flow)?`<label class="row"><input type="checkbox" name="connectFirst">${t('Connect the first verified channel after Windows approval','Подключить первый проверенный канал после подтверждения в Windows')}</label>`:
     canConnect(flow)?`<p>${t('After verification, approve the Windows prompt to start the tunnel.','После проверки разрешите запуск туннеля в окне Windows.')}</p>`:''}`;
   submit=remove?t('Remove relay','Удалить службу'):canConnect(flow)&&!batch?t('Install & connect','Установить и подключить'):t('Install & verify','Установить и проверить');
  }
  return `<section class="card pad setup"><aside class="stack"><h2>${title}</h2><p>${context}</p>
   <ol class="steps stack muted">${labels.map((label,i)=>`<li class="row" ${i+1===step?'aria-current="step"':''}><span>${i+1<step?icon('check',14):i+1}</span>${label}</li>`).join('')}</ol>${step>1?preview():''}</aside>
   <form class="stack" autocomplete="off" data-vps="${step}">${content}
    <button class="primary" ${disabled(locked())}>${remove&&step===3?'':icon(step===3?'lock':'arrow')}${submit}</button>
    ${step>1||snapshot.installations.length?btn('vpn-cancel',t('Cancel','Отмена'),'','ghost'):''}</form></section>`;
 }


 // Never place the SSH credential in the view model.
 document.addEventListener('change',event=>{
  if(event.target.id==='vpn-pool-add'&&!busy&&!modal.open)action('vpn-pool-add',event.target.value);
 });
 document.addEventListener('input',event=>{
  const field=event.target;
  if(field.id==='vpn-search'||field.id==='vpn-filter'){
   if(field.id==='vpn-search')query=field.value;else filter=field.value;
   offset=0;$('#vpn-rows').innerHTML=rows();return;
  }
  if(!flow||!field.closest('form[data-vps="1"]'))return;
  const row=field.closest('[data-plan]');
  if(row){
   const channel=flow.channels[+row.dataset.plan];
   if(field.name==='port')channel.port=field.value;
   if(field.name==='cipher'){
    channel.method=field.value;
    for(const preset of document.querySelectorAll('[data-action="vpn-preset"]'))
     preset.setAttribute('aria-pressed','false');
   }
  }else if(['server','port','ssh_port','deviceCipher'].includes(field.name)){
   flow[field.name]=field.value;
   if($('#ssh-value')){
    $('#ssh-value').textContent=flow.ssh_port;
    $('#relay-value').textContent=flow.port;
    flow.expanded=field.form.querySelector('details').open;
   }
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
   const {format,server,port,key}=raw;
   const selected=method(r),v1=selected===methods[0];
   if(!methods.includes(selected)||server!==r.server||port!==r.port||
      format!==(v1?'waymesh-client/v1':'waymesh-client/v2')||
      Object.keys(raw).length!==(v1?4:5)||(!v1&&raw.method!==selected))throw Error();
   const bytes=selected===methods[1]?16:32;
   if(typeof key!=='string'||key.length>44)throw Error();
   const decoded=atob(key);
   if(decoded.length!==bytes||btoa(decoded)!==key||decoded==='\0'.repeat(bytes))throw Error();
   const data=v1?{format,server,port,key}:{format,server,port,method:selected,key};
   const link=document.createElement('a');
   const url=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}));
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
   const channels=target.channels||[{port,method:method(target)}];
   flow={server,ssh_port,port,device,id,remove,fingerprint,step:2,channels,batch:target.batch};
  });
 }
 function validatePlan(){
  const server=flow.server.trim(),ssh_port=+flow.ssh_port;
  const batch=!flow.device&&flow.advanced;
  const single=flow.device&&flow.advanced?flow.deviceCipher??methods[0]:methods[0];
  const channels=batch?flow.channels.map(c=>({port:+c.port,method:c.method})):[{port:+flow.port,method:single}];
  const octets=server.split('.');
  if(octets.length!==4||octets.some(x=>!/^(0|[1-9]\d{0,2})$/.test(x)||+x>255))
   failure=t('Enter a valid IPv4 address.','Введите корректный IPv4-адрес.');
  else if(channels.length<1||channels.length>16||channels.some(c=>!methods.includes(c.method)||!Number.isInteger(c.port)||c.port<1024||c.port>65535))
   failure=t('Choose 1–16 channels on ports 1024–65535.','Выберите от 1 до 16 каналов на портах 1024–65535.');
  else if(new Set(channels.map(c=>c.port)).size!==channels.length||
   channels.some(c=>c.port===ssh_port||snapshot.installations.some(r=>r.server===server&&r.port===c.port)))
   failure=t('Choose distinct, unused VPN ports different from SSH.','Выберите разные свободные порты VPN, отличные от SSH.');
  if(failure){flow.expanded=true;paint();return}
  discover({server,ssh_port,port:channels[0].port,device:flow.device,channels,batch});
 }
 function submit(form){
  if(!visible()||locked()||snapshot.active_id||!flow||+form.dataset.vps!==flow.step)return;
  failure='';
  if(flow.step===1)return validatePlan();
  if(flow.step===2){
   flow.step=3;paint();$('#vps-secret')?.focus();return;
  }
  const {server,ssh_port,port,device,fingerprint,id,remove,key,batch,channels}=flow;
  const connect=!remove&&canConnect(flow)&&(!batch||form.elements.connectFirst.checked);
  const target=remove?{id,fingerprint}:{server,ssh_port,device,fingerprint,
   ...(batch?{channels}:{port,method:channels[0].method})};
  const firstNew=snapshot.installations.length;
  const field=$('#vps-secret');
  target[key?'private_key':'password']=field.value;
  field.value='';flow=null;outcome=null;
  const name=remove?'remove':batch?'batch':'install';
  run(name,async()=>{
   const request=api('vps/'+name,target);
   delete target.password;delete target.private_key;
   const result=await request;
   if(batch){
    if(!Array.isArray(result?.results)||result.results.length!==channels.length)throw new TypeError();
    outcome={server,results:result.results};
   }
   const selected=batch?result.results.find(r=>r.id&&r.status==='ready'):result;
   if(!remove){
    filter='all';query='';
    if(!id)offset=Math.floor(firstNew/pageSize)*pageSize;
   }
   if(connect&&selected?.id&&visible()){
    operation='connect';paint();
    await api('vps/connect',{id:selected.id});
   }
  });
 }

 async function checkAll(){
  const targets=snapshot.installations.map(r=>r.id);
  let failed=0;
  const current={done:0,total:targets.length};
  checking=current;
  try{
   for(const id of targets){
    if(!visible()||checking!==current||snapshot.active_id||offline)break;
    paint();
    try{await api('vps/probe',{id})}
    catch(error){
     if(error.status!==502)throw error;
     failed++;
    }
    current.done++;
    if(checking!==current)break;
    await refresh();
   }
   if(visible()&&checking===current)
    notify(`${t('Checked','Проверено')} ${current.done}/${current.total} · ${t('Failed','Ошибок')} ${failed}`);
  }finally{if(checking===current)checking=null}
 }
 function action(name,id){
  if(!visible())return;
  if(name==='vpn-refresh')return void refresh();
  if(name==='vpn-disconnect'&&snapshot?.active_id===id&&!stopping)
   return void run('disconnect',()=>api('vps/disconnect',{id}));
  if(name==='vpn-cancel'){flow=null;failure='';paint();return}
  if(name==='vpn-page'){offset=+id;$('#vpn-rows').innerHTML=rows();$('.relays').scrollIntoView();return}
  if(name==='vpn-dismiss'){outcome=null;paint();return}
  if(name==='vpn-stop'){checking=null;paint();return}
  if(locked()||!snapshot)return;
  const r=installation(id);
  switch(name){
   case 'vpn-pool-mode':
    if(snapshot.active_id||!Object.hasOwn(modeNames(),id))return;
    mode=id;break;
   case 'vpn-pool-add':
    if(snapshot.active_id||!eligible(r)||members.length>=poolLimit||members.includes(id))return;
    members.push(id);break;
   case 'vpn-pool-drop':case 'vpn-pool-up':case 'vpn-pool-down':{
    const index=members.indexOf(id);
    if(snapshot.active_id||index===-1)return;
    if(name==='vpn-pool-drop')members.splice(index,1);
    else{
     const to=index+(name==='vpn-pool-up'?-1:1);
     if(to<0||to>=members.length)return;
     [members[index],members[to]]=[members[to],members[index]];
    }
    paint();
    if(document.activeElement===document.body){
     const next=name==='vpn-pool-drop'?$('#vpn-pool-add'):
      $(`[data-member="${CSS.escape(id)}"] button:enabled`);
     next?.focus();
    }
    return;
   }
   case 'vpn-pool-connect':{
    if(snapshot.active_id||members.length<2||members.length>poolLimit||
     members.some(id=>!eligible(installation(id))))return;
    const ids=members.slice();
    outcome=null;
    run('connect',()=>api('vps/pool',{ids,mode}));
    return;
   }
   case 'vpn-add':case 'vpn-advanced':case 'vpn-another':
    if(snapshot.active_id||!snapshot.relay_available)return;
    outcome=null;
    flow=newFlow(name==='vpn-add',r,name!=='vpn-add');
    break;
   case 'vpn-mode':
    if(!flow.device){
     if(!flow.advanced)flow.channels[0].port=flow.port;
     else flow.port=flow.channels[0].port;
    }
    flow.advanced=id==='advanced';
    break;
   case 'vpn-preset':
    flow.channels=[{port:flow.channels[0].port,method:methods[0]}];
    while(flow.channels.length<Math.min(16,+id))addChannel();
    break;
   case 'vpn-append':if(flow.channels.length<16)addChannel();break;
   case 'vpn-drop':if(flow.channels.length>1)flow.channels.splice(+id,1);break;
   case 'vpn-all':
    if(!snapshot.active_id)run('all',checkAll);
    return;
   case 'vpn-role':
    if(flow.advanced&&flow.device!==(id==='device')){
     if(flow.device)flow.channels[0].port=flow.port;
     else flow.port=flow.channels[0].port;
    }
    flow.device=id==='device';
    break;
   case 'vpn-method':flow.key=id==='key';break;
   case 'vpn-profile':if(r?.device&&r.status==='ready'&&methods.includes(method(r)))profile(r);return;
   case 'vpn-download':{
    if(!r?.device||r.status!=='ready'||!methods.includes(method(r)))return;
    closeModal();run('export',()=>download(r));return;
   }
   case 'vpn-retry':case 'vpn-remove':
    if(r&&!snapshot.active_id&&(!r.removal_pending||name==='vpn-remove'))discover({...r,remove:name==='vpn-remove'});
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

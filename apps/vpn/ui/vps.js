// The local tunnel and saved relay checks are independent of policy previews.
// Only public descriptors enter the view model. Never copy credentials into it.
const vpnPage=(()=>{
 let snapshot,flow,operation='',failure='',offline=false,stopping=false,poll,sequence=0;
 // A single pinned setup may reuse its login across explicit actions. Never
 // serialize the credential with a draft, a view or a status response.
 let login;
 let query='',filter='all',offset=0,outcome,checking;
 let members=[],mode='quality',eventNotice='';
 const poolLimit=6;
 const pageSize=8;
 const {defaultCipher}=channelLab;
 const method=r=>r.method??defaultCipher;
 const cipher=r=>esc(channelLab.label(method(r)));
 const engine=r=>!channelLab.isSS(method(r));
 const xudp=r=>channelLab.info(method(r))?.datagrams==='XUDP';
 const listener=r=>channelLab.socket(method(r));
 const combined=channels=>channels.every(c=>listener(c)===listener(channels[0]))?listener(channels[0]):'TCP + UDP';
 const knownPlan=plan=>plan.channels.every(c=>channelLab.info(c.method));
 const pendingChange=()=>snapshot?.installations.find(r=>r.change_pending);
 const pendingTrials=()=>snapshot?.trial_pending??[];
 const blocked=server=>pendingTrials().some(r=>r.server===server);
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
 const working=()=>offline||operation||snapshot?.busy||stopping;
 const locked=()=>working()||pendingChange();
 const disabled=condition=>condition?'disabled':'';
 const installation=id=>snapshot?.installations.find(item=>item.id===id);
 const reserved=(server,port,except)=>snapshot.installations.some(i=>i.server===server&&i.port===port)||
  snapshot.drafts?.some(d=>d.id!==except&&d.server===server&&d.channels.some(c=>c.port===port));
 const endpoint=r=>esc(r.server)+':'+esc(r.port);
 const role=device=>device?t('Phone or Mac','Телефон или Mac'):t('This PC','Этот ПК');
 const isExit=r=>r?.role==='exit';
 const waiting=r=>isExit(r)&&r.status==='waiting'&&!r.entry_id&&!r.removal_pending;
 const availableExit=(r,except)=>waiting(r)&&!blocked(r.server)&&!snapshot.drafts?.some(d=>d.id!==except&&d.setup?.exit_id===r.id);
 const exitBlocked=r=>r?.role==='entry'&&blocked(installation(r.exit_id)?.server);
 const usable=r=>r&&!isExit(r)&&r.status!=='blocked'&&!r.removal_pending&&!exitBlocked(r);
 const checkable=r=>usable(r)&&!blocked(r.server);
 const canConnect=r=>usable(r)&&!r.device&&snapshot.worker_available;
 const eligible=r=>r?.device===false&&r.status==='ready'&&canConnect(r)&&!blocked(r.server);
 const retryable=r=>r&&!r.relay_changed&&!r.removal_pending&&!exitBlocked(r)&&['pending','failed'].includes(r.status)&&(!isExit(r)||!r.entry_id);
 const changedBuild=()=>t('The relay binary changed. Open the original build to continue installation.',
  'Серверная программа изменилась. Для продолжения установки откройте исходную сборку.');
 const paired=r=>isExit(r)&&!!r.entry_id&&!!installation(r.entry_id);
 const purpose=r=>isExit(r)?t('Exit B','Выход B'):r.role==='entry'?t('Entry A','Вход A')+' · '+role(r.device):role(r.device);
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
  plan:t('Saving settings on this computer…','Сохраняем настройки на этом компьютере…'),
  preflight:t('Checking the server without making changes…','Проверяем сервер без изменений…'),
  trial:t('Testing a temporary channel and confirming cleanup…','Проверяем временный канал и подтверждаем очистку…'),
  channel:t('Waiting for confirmation…','Ждём подтверждения…'),
  dependencies:t('Installing the approved packages…','Устанавливаем подтверждённые пакеты…'),
  exit:t('Preparing exit B and checking local listeners…','Готовим выход B и проверяем локальные порты…'),
  batch:t('Installing and checking each channel…','Устанавливаем и проверяем каждый канал…'),
  all:t('Checking all channels…','Проверяем все каналы…'),
  install:flow?.channels?.some(xudp)?t('Installing the relay and verifying TCP and XUDP…','Устанавливаем сервер и проверяем TCP и XUDP…'):
   t('Installing the relay and verifying TCP and UDP…','Устанавливаем сервер и проверяем TCP и UDP…'),
  remove:t('Removing the selected relay…','Удаляем выбранную службу…'),
  probe:t('Verifying both transports…','Проверяем оба транспорта…'),
  connect:t('Starting the tunnel. Check for a Windows prompt.','Запускаем туннель. Проверьте запрос Windows.'),
  export:t('Preparing the private profile…','Готовим приватный профиль…')
 });

 function reset(){
  clearTimeout(poll);sequence++;
  query='';filter='all';offset=0;outcome=checking=null;
  members=[];mode='quality';clearEventNotice();
  snapshot=flow=login=null;operation=failure='';offline=stopping=false;
 }
 function leave(){
  const field=$('#vps-secret');
  if(field)field.value='';
  clearTimeout(poll);flow=checking=login=null;clearEventNotice();
 }
 async function start(){
  reset();
  await refresh();
  return offline||snapshot?.relay_available||snapshot?.active_id||snapshot?.installations.length||pendingTrials().length;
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
   const version=channelLab.version;
   if(!channelLab.statusOK(next)||!Object.hasOwn(status(),next.connection)||
    next.drafts!==undefined&&(!Array.isArray(next.drafts)||next.drafts.some(d=>!Array.isArray(d?.channels)))||
    next.pool&&(!Array.isArray(next.pool.channels)||!Array.isArray(next.pool.history)))throw Error();
   const changed=offline||JSON.stringify(next)!==JSON.stringify(snapshot);
   const previous=snapshot?.pool?.history[0];
   snapshot=next;offline=false;
   if(flow&&flow.step>1&&version!==channelLab.version&&!flow.remove){
    flow=login=null;
    failure=t('Channel methods changed. Review the saved settings again.','Методы каналов изменились. Проверьте сохранённые настройки заново.');
   }
   if(flow&&operation!=='trial'&&(pendingChange()||blocked(flow.server)))flow=login=null;
   if(flow&&!['plan','install','batch','exit','remove'].includes(operation)&&(!validTarget(flow)||next.active_id)){
    if(flow.replace_id&&!next.active_id)editSettings();else flow=login=null;
    failure||=t('Server state changed. Review saved channels before retrying.',
     'Состояние сервера изменилось. Проверьте сохранённые каналы перед повтором.');
   }
   members=members.filter(id=>eligible(installation(id)));
   const event=next.pool?.history[0];
   if(visible()&&event&&eventReason(event)!=='selected'&&JSON.stringify(event)!==JSON.stringify(previous)){
    eventNotice=eventLabel(eventReason(event));
    notify(eventNotice);
   }
   if(changed)paint();
  }catch{
   if(ticket!==sequence)return;
   if(!offline){offline=true;if(login)requireLogin();paint()}
  }
  if(ticket===sequence)schedule();
  return ticket===sequence&&!offline;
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
   const setup=available&&(flow||!installations.length&&!snapshot.drafts?.length&&!pendingTrials().length);
   if(!operation)body+=recovery();
   if(!relay_available)body+=`<p>${t('This build cannot install relays. Open the packaged release to add a VPS.','Для установки на VPS откройте сборку со встроенной серверной программой.')}</p>`;
   if(!worker_available)body+=`<p>${t('This build cannot start a Windows tunnel. You can still manage servers and device profiles.','Эта сборка не запускает туннель Windows. Управление серверами и профилями доступно.')}</p>`;
   if((setup||flow?.remove)&&!active_id&&!operation){
    flow??=newFlow(!worker_available);
    body+=wizard();
   }else if(installations.length||snapshot.drafts?.length||pendingTrials().length){
    if(snapshot.pool)body+=livePool(snapshot.pool);
    else if(!active_id&&worker_available)body+=poolSetup(installations.filter(eligible));
    if(!active_id&&relay_available)body+=savedPlans();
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

 function recovery(){
  const pending=pendingChange();
  return [...pendingTrials(),...(pending?[pending]:[])].map(r=>{
   const change=!!r.change_pending;
   const message=change?t('An interrupted change can be completed or rolled back. Use the same build and sign in again.',
    'Прерванное изменение можно завершить или откатить. Откройте ту же сборку и войдите по SSH заново.'):
    t('This VPS is blocked until cleanup is confirmed. Sign in again to remove only the temporary service.',
     'До подтверждения очистки этот VPS заблокирован. Войдите по SSH заново, чтобы удалить только временную службу.');
   return `<section class="card boardtop lab-recovery stack tight">
    <h2>${change?t('Channel change','Изменение канала'):t('Trial cleanup','Очистка после пробы')} · ${endpoint(r)}</h2>
    ${snapshot.busy?`<p>${t('Waiting for confirmation…','Ждём подтверждения…')}</p>`:
     `<p>${message}</p><div class="row">${btn(change?'vpn-change':'vpn-cleanup',
      change?t('Recover channel','Восстановить канал'):t('Retry cleanup','Повторить очистку'),
      'refresh','primary',r.id,disabled(working()||snapshot.active_id||change&&!snapshot.relay_available))}</div>`}
   </section>`;
  }).join('');
 }
 function manage(record,cleanup=false){
  if(!record||snapshot.active_id||working())return;
  const current=()=>{
   if(!visible()||working()||snapshot.active_id)return false;
   if(cleanup)return pendingTrials().some(r=>r.id===record.id&&r.fingerprint===record.fingerprint&&
     r.server===record.server&&r.ssh_port===record.ssh_port&&r.port===record.port);
   const live=installation(record.id);
   return !!live&&snapshot.relay_available&&live.generation===record.generation&&live.fingerprint===record.fingerprint&&
    (record.change_pending?live.change_pending?.change_id===record.change_pending.change_id:
     live.method===record.method&&channelLab.info(live.method)&&live.changeable&&!live.pro_managed&&
     !isExit(live)&&!pendingChange()&&!blocked(live.server)&&!exitBlocked(live));
  };
  if(!current())return;
  const started=()=>{operation='channel';paint();schedule()};
  const done=async({failed,message})=>{
   if(failed)failure=message;
   await refresh();
   if(operation==='channel')operation='';
   paint();
  };
  failure='';
  void (cleanup?channelLab.cleanup:channelLab.edit)({record,current,started,done});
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
   r.status==='blocked'?`<b class="error">${t('Entry blocked. Remove A when SSH is available.','Вход заблокирован. Удалите A, когда появится доступ по SSH.')}</b>`:
   isExit(r)&&r.status==='waiting'?`<b class="accent">${t('Waiting for A','Ожидает вход A')}</b><small>${t('Local listeners checked only','Проверены только локальные порты')}</small>`:
   isExit(r)&&r.status==='paired'?`<b>${t('Paired with A','Связан с A')}</b><small>${t('Check via A. Remove A first.','Проверяйте через A. Сначала удалите A.')}</small>`:
   isExit(r)&&r.status==='retired'?`<b>${t('A removed. Remove this exit.','A удалён. Удалите этот выход.')}</b>`:
   r.change_pending?`<b class="error">${t('Change unconfirmed','Изменение не подтверждено')}</b>`:
   r.status==='ready'?`<span class="badge">${icon('check',14)}${xudp(r)?t('TCP and XUDP verified','TCP и XUDP проверены'):t('TCP and UDP verified','TCP и UDP проверены')}</span>`:
   r.status==='failed'?`<b class="error">${t('Check failed','Ошибка проверки')}</b>`:
   `<span class="muted">${t('Pending verification','Ожидает проверки')}</span>`;
  const duration=r.probe_ms==null?'':`${esc(r.probe_ms)} ${t('ms','мс')} · `;
  return `<div class="stack tight">${summary}
   ${r.relay_changed&&!r.removal_pending&&['pending','failed'].includes(r.status)?`<small class="error">${changedBuild()}</small>`:
     r.status==='pending'&&!r.removal_pending&&!r.change_pending?`<small>${t('Continue installation to verify the service over SSH.','Продолжите установку, чтобы проверить службу по SSH.')}</small>`:''}
   ${r.probed_at?`<small>${duration}${esc(dateTime(r.probed_at))}</small>`:''}
   ${r.error?`<p class="error">${esc(r.error)}</p>`:''}</div>`;
 }
 function routeNote(r){
  if(isExit(r))return `<small>${t('Only from A','Только от A')} · ${esc(r.source)}</small>`;
  const exit=installation(r.exit_id);
  return exit?`<small>→ B · ${endpoint(exit)}</small>`:'';
 }
 function card(r){
  const ready=r.status==='ready'&&usable(r),active=!!snapshot.active_id,current=r.id===currentId();
  const member=snapshot.pool?.channels.find(c=>c.id===r.id);
  const outage=!offline&&r.id===snapshot.active_id&&snapshot.connection==='outage';
  const action=(name,label,pic,style='',block=false)=>btn('vpn-'+name,label,pic,style,r.id,disabled(locked()||blocked(r.server)||block));
  return `<article class="relay ${current?'current':''}" data-relay="${esc(r.id)}">
   <div class="stack tight"><h3>${endpoint(r)}</h3><small>${purpose(r)} · SSH ${esc(r.ssh_port)}</small>
    ${routeNote(r)}
    ${snapshot.relay_available?action('another',t('Add to this VPS','Добавить на этот VPS'),'plus','more',active):''}</div>
   <div class="stack tight"><b>${esc(channelLab.protocol(method(r)))}</b><span>${engine(r)?channelLab.details(method(r)):cipher(r)}</span><small>${channelLab.transport(method(r))}</small></div>
   <div class="stack tight">${member?poolState(member):outage?
    `<b class="error">${status().outage}</b>`:
    (current?`<b class="accent">${status()[snapshot.connection]}</b>`:'')+verification(r)}</div>
   <div class="row actions">
    ${ready&&canConnect(r)&&!active?action('connect',t('Connect','Подключить'),'shield','primary'):''}
    ${ready&&r.device&&channelLab.ss.includes(method(r))?action('profile',t('Get profile','Получить профиль'),'down','primary'):''}
    ${availableExit(r)&&snapshot.relay_available?action('entry',t('Set up entry A','Настроить вход A'),'arrow','primary',active):''}
    ${retryable(r)&&!r.change_pending&&snapshot.relay_available?action('retry',t('Continue installation','Продолжить установку'),'refresh','',active):''}
    ${r.changeable&&!r.change_pending&&!isExit(r)&&!exitBlocked(r)?r.pro_managed?`<small>${t('Edit in Pro','Изменение в «Профи»')}</small>`:
     action('change',t('Edit','Изменить'),'edit','',active||!snapshot.relay_available||!channelLab.info(r.method)||blocked(r.server)):''}
    ${usable(r)?action('probe',t('Check','Проверить'),'pulse','',active):''}
    ${paired(r)?action('emergency',t('Emergency shutdown of B','Экстренно отключить B'),'','danger',active):
     action('remove',t('Remove','Удалить'),'','danger',active)}
   </div>
  </article>`;
 }
 function channelList(){
  const {installations,active_id,relay_available}=snapshot;
  const ready=installations.filter(r=>checkable(r)&&r.status==='ready').length;
  const checks=installations.filter(checkable).length;
  const filters={
   all:t('All channels','Все каналы'),ready:t('Verified','Проверены'),failed:t('Failed','С ошибками'),
   pending:t('Pending','Ожидают проверки'),pc:role(false),device:role(true),
   entry:t('Entries A','Входы A'),exit:t('Exits B','Выходы B'),blocked:t('Blocked','Заблокированы')
  };
  const search=t('Search by server, port or cipher','Поиск по серверу, порту или шифру');
  const servers=new Set(installations.map(r=>r.server)).size;
  return `<div class="split">
   <div class="stack tight"><h2>${t('Channels','Каналы')} <span class="counter">${installations.length}</span></h2>
    <p>${snapshot.pool?t('Verified at setup or last check','Проверены при установке или вручную'):t('Verified','Проверено')} ${ready} / ${checks} · VPS ${servers}</p></div>
   <div class="row">
    ${btn('vpn-all',t('Check all','Проверить все')+` (${checks})`,'pulse','','',disabled(locked()||active_id||!checks))}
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
   (filter==='all'||filter===r.status||filter===r.role||(!isExit(r)&&filter===(r.device?'device':'pc')))&&
   [r.server+':'+r.port,method(r),channelLab.label(method(r))].join(' ').toLowerCase().includes(term));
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
 function savedPlans(){
  return (snapshot.drafts||[]).map(plan=>`<section class="card boardtop stack draft" data-draft="${esc(plan.id)}">
   <div class="split"><h2>${t('Unfinished setup','Незавершённая установка')} · ${esc(plan.server)}</h2>
    <small>${plan.setup?purpose(plan.setup)+' · ':''}SSH ${esc(plan.ssh_port)}</small></div>
   ${plan.setup?routeNote(plan.setup):''}
   <div class="row">${plan.channels.map(c=>{
    const r=snapshot.installations.find(i=>i.server===plan.server&&i.port===c.port);
    const ready=r?.status==='ready'&&!r.removal_pending;
    return `<span class="badge ${ready?'':'unfinished'}">${icon(ready?'check':'pulse',14)}${esc(c.port)} · ${ready?t('Verified','Проверен'):
     r?.removal_pending?t('Removal unconfirmed','Удаление не подтверждено'):r?t('Unfinished','Не завершён'):t('Not started','Не начат')}</span>`;
   }).join('')}</div>
   <small>${plan.relay_changed?changedBuild():plan.setup?t('Settings saved locally. Verify SSH and check the server again. Package approval and login are never saved.',
    'Настройки сохранены на компьютере. Снова сверьте SSH и проверьте сервер. Данные входа и согласие на установку пакетов не сохраняются.'):
    t('Verify SSH again to recheck all ports. Forgetting the plan keeps installed services and keys.',
    'Снова сверьте SSH, чтобы проверить все порты. При удалении плана службы и ключи останутся.')}</small>
   <div class="row">
    ${plan.relay_changed?'':btn('vpn-resume',t('Continue installation','Продолжить установку'),'arrow','primary',plan.id,disabled(locked()||!knownPlan(plan)||blocked(plan.server)))}
    ${plan.setup&&!plan.relay_changed?btn('vpn-edit-plan',t('Edit settings','Изменить настройки'),'','ghost',plan.id,disabled(locked()||!knownPlan(plan)||blocked(plan.server))):''}
    ${btn('vpn-forget',t('Forget plan','Удалить план'),'','ghost',plan.id,disabled(locked()))}
   </div></section>`).join('');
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
   ...(snapshot.drafts||[]).filter(d=>d.server===server.trim()).flatMap(d=>d.channels.map(c=>c.port)),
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
  return {server,ssh_port,port,device,step:1,advanced,auto:!advanced,role:'direct',source:'',exit_id:'',channels:[{port,method:defaultCipher}]};
 }
 function choice(action,value,label,selected){
  return btn('vpn-'+action,label,'','',value,`aria-pressed="${selected}" ${disabled(locked())}`);
 }

 function addChannel(){
  const {channels,server,ssh_port}=flow;
  const last=Number(channels.at(-1)?.port);
  const start=Number.isInteger(last)&&last>=1024&&last<=65535?last+1:24465;
  const port=nextPort(server,ssh_port,channels,start);
  channels.push({port,method:channelLab.ss[channels.length%channelLab.ss.length]});
 }
 const cipherOptions=channelLab.cipherOptions;
 function plan(){
  const {channels,ssh_port}=flow;
  return `<section class="stack item plan">
   <h3>${t('Direct channels','Прямые каналы')}</h3>
   <p>${t('Choose up to 16 ports. Each channel has its own service and key.','Выберите до 16 портов. У каждого канала своя служба и ключ.')}</p>
   ${num('ssh_port','SSH',ssh_port,65535)}
   <div class="switch">${[1,3,6,12].map(n=>choice('preset',n,n===3?t('All 3 ciphers','Все 3 шифра'):String(n),
    n===channels.length&&channels.every((c,i)=>c.method===channelLab.ss[i%channelLab.ss.length]))).join('')}</div>
   ${channels.map((c,i)=>`<div class="plan-line" data-plan="${i}">
    ${num('port',t('Port','Порт')+` ${i+1} · ${listener(c)}`,c.port,65535,1024)}
    <div class="stack tight">
     <label>${t('Protocol','Протокол')} ${i+1}<select name="protocol">${channelLab.protocols(c.method)}</select></label>
     ${engine(c)?`<small>${channelLab.details(c.method)}</small>`:
      `<label>${t('Cipher','Шифр')} ${i+1}<select name="cipher">${cipherOptions(c.method)}</select></label>`}
    </div>
    ${ib('vpn-drop',t('Remove row','Убрать строку')+` ${i+1}`,'close',i,channels.length===1)}
   </div>`).join('')}
   ${btn('vpn-append',t('Add channel','Добавить канал')+` · ${channels.length}/16`,'plus','','',disabled(channels.length>=16))}
  </section>`;
 }
 function ports(){
  const {advanced,device,port,ssh_port}=flow;
  if(!device&&advanced&&flow.role==='direct')return plan();
  const desktop=!device&&flow.role==='direct';
  const channel=flow.channels[0];
  const socket=flow.auto?combined(channelLab.seed(port,desktop)):desktop?listener(channel):'TCP + UDP';
  const inputs=`<div class="cols">${num('ssh_port','SSH',ssh_port,65535)}${num('port','VPN · '+socket,port,65535,1024)}</div>`;
  if(!flow.auto&&desktop)return `<section class="stack item plan">${inputs}
   <label>${t('Protocol','Протокол')}<select name="protocol">${channelLab.protocols(channel.method)}</select></label>
   ${engine(channel)?`<small>${channelLab.details(channel.method)}</small>`:
    `<label>${t('Cipher','Шифр')}<select name="cipher">${cipherOptions(channel.method)}</select></label>`}
  </section>`;
  if(!flow.auto)return `<section class="stack item plan">
   <h3>Shadowsocks 2022 · TCP + UDP</h3>${inputs}
   <label>${t('Cipher','Шифр')}<select name="deviceCipher">${cipherOptions(flow.deviceCipher)}</select></label>
  </section>`;
  return `<details ${flow.expanded?'open':''}><summary>${t('Ports','Порты')} · SSH <span id="ssh-value">${esc(ssh_port)}</span> · VPN <span id="relay-value">${esc(port)}</span> · ${socket}</summary>${inputs}</details>`;
 }
 function chainOptions(){
  const exits=snapshot.installations.filter(r=>availableExit(r,flow.replace_id));
  const links=[
   ['direct',t('Direct','Обычный')],['exit',t('Exit B','Выход B')],['entry',t('Entry via exit','Вход через выход')]
  ];
  return `<div class="stack tight">
   <label>${t('Server role','Роль сервера')}
    <select name="linkRole">${links.map(([value,name])=>`<option value="${value}" ${flow.role===value?'selected':''}>${name}</option>`).join('')}</select>
   </label>
   ${isExit(flow)?`<p>${t('Prepare B first. Reserve this port for one entry A. Allow TCP and UDP from A on B and at the provider.',
    'Сначала подготовьте B. Выделите порт для одного входа A. Разрешите TCP и UDP от A на B и у провайдера.')}</p>
    ${field('source',t('Public IPv4 of entry A','Внешний IPv4 входа A'),flow.source,'maxlength="15" inputmode="decimal" spellcheck="false"')}`:
    flow.role==='entry'?`<label>${t('Prepared exit B','Подготовленный выход B')}
     <select required name="exit_id"><option value="">${t('Choose exit','Выберите выход')}</option>
      ${exits.map(r=>`<option value="${esc(r.id)}" ${flow.exit_id===r.id?'selected':''}>${endpoint(r)} · A ${esc(r.source)}</option>`).join('')}
     </select></label>
     <p>${exits.length?t('Clients get the key for A only. Each exit accepts a single entry.','Клиентам выдаётся только ключ A. Для каждого выхода нужен отдельный вход.'):
      t('Prepare an exit B first.','Сначала подготовьте выход B.')}</p>`:
    `<small>${t('For two VPSs, prepare exit B first, then add entry A.','Для двух VPS сначала подготовьте выход B, затем добавьте вход A.')}</small>`}
  </div>`;
 }
 function preview(){
  const {channels,remove}=flow;
  if(flow.auto)return `<div class="stack tight item">
   <b>${t('Trial port','Порт для проб')} · ${esc(flow.port)} · ${combined(channelLab.seed(flow.port,!flow.device))}</b>
   <small>${t('Choose what to install after comparing channels.','После сравнения выберите канал для установки.')}</small>
  </div>`;
  return `<div class="stack tight item">
   <b>${remove?t('Services to remove','Служб к удалению'):t('Services to install','Служб к установке')} · ${channels.length}</b>
   ${channels.map(r=>`<div class="split"><b>${esc(r.port)} · ${listener(r)}</b><span>${cipher(r)}</span></div>`).join('')}
   ${routeNote(flow)}
  </div>`;
 }
 const platform=r=>['debian','ubuntu'].includes(r.os)&&r.x86_64&&r.root&&r.systemd;
 const portOK=p=>p.state==='free'||['owned','incomplete'].includes(p.state)&&(!!flow.id||
  !!flow.draft&&snapshot.installations.some(i=>i.server===flow.server&&i.port===p.port));
 const platformReady=r=>platform(r)&&r.space&&r.paths&&!r.busy&&!r.missing.length;
 const readyToInstall=r=>platformReady(r)&&r.ports.every(p=>portOK(p)&&p.firewall!=='restricted');
 const freePort=p=>p?.state==='free'&&p.firewall!=='restricted';
 const canRepair=r=>platform(r)&&r.apt&&!r.busy&&r.missing.length&&r.packages.length;
 const firewalls=()=>({
  unknown:t('Unknown','Неизвестно'),allowed:t('Allowed','Разрешено'),restricted:t('Review rules','Проверьте правила')
 });
 const portStates=()=>({
  free:t('Both free','Оба свободны'),tcp:t('TCP in use','TCP занят'),udp:t('UDP in use','UDP занят'),
  tcp_udp:t('Both in use','Оба заняты'),ssh:t('SSH port','Порт SSH'),owned:t('Saved service','Своя служба'),
  incomplete:t('Can resume','Можно продолжить'),unhealthy:t('Service unhealthy','Сбой службы'),
  conflict:t('Conflict','Конфликт'),unknown:t('Unknown','Неизвестно')
 });
 function replacements(r){
  if(flow.id||flow.draft)return [];
  const blocked=r.ports.filter(p=>!portOK(p)||p.firewall==='restricted');
  const free=r.suggested.filter(p=>p.state==='free'&&p.firewall!=='restricted'&&p.port!==flow.ssh_port&&
   !reserved(flow.server,p.port));
  return blocked.length>free.length?[]:blocked.map((p,i)=>({from:p.port,to:free[i]}));
 }
 function packageOffer(r){
  return `<section class="stack item packages">
   <h3>${t('Missing packages','Недостающие пакеты')}</h3>
   <b>${esc(r.packages.join(', '))}</b>
   <small>${t('APT may also install required libraries. No automatic rollback. Waymesh will check the server again.',
    'APT может добавить нужные библиотеки. Автоматического отката нет. Затем Waymesh повторно проверит сервер.')}</small>
    <label class="row"><input type="checkbox" name="refresh_indexes"><span>${t('Refresh APT indexes','Обновить индексы APT')}
    ${r.indexes?'':t('(required because indexes are empty)','(обязательно, индексы пусты)')}</span></label>
   <label class="row"><input type="checkbox" name="approvePackages"><span>${t('I approve these packages on','Подтверждаю установку этих пакетов на')} ${esc(flow.server)}</span></label>
   ${btn('vpn-dependencies',t('Install missing packages','Установить недостающие пакеты'),'lock','','','disabled')}
  </section>`;
 }
 function inventory(r){
  const good=readyToInstall(r),swap=replacements(r);
  const facts=[
   [r.os==='debian'?'Debian ≥ 12':r.os==='ubuntu'?'Ubuntu ≥ 24.04':t('Unsupported OS','Несовместимая ОС'),r.os!=='unsupported'],
   ['x86-64',r.x86_64],['root',r.root],['systemd',r.systemd],
   [t('Free space','Место на диске'),r.space],[t('Install paths','Пути установки'),r.paths],
   [t('Utilities','Утилиты'),!r.missing.length],[t('Installer idle','Установщик свободен'),!r.busy]
  ];
  const tips=[];
  if(!platform(r))tips.push(t('Use Debian 12+ or Ubuntu 24.04+ x86-64 with systemd and root SSH.','Нужен Debian 12+ или Ubuntu 24.04+ x86-64 с systemd и SSH для root.'));
  if(!r.paths||!r.space)tips.push(t('Check permissions, systemd directories and free space under /opt.','Проверьте права, каталоги systemd и свободное место в /opt.'));
  if(r.busy)tips.push(t('Wait for the other installation to finish.','Дождитесь завершения другой установки.'));
  if(r.missing.length){
   tips.push(t('Missing utilities','Не найдены утилиты')+' · '+esc(r.missing.join(', ')));
   if(!r.apt)tips.push(t('APT unavailable.','APT недоступен.'));
   if(r.missing.length>r.packages.length)tips.push(t('Restore tools outside the package list manually.','Восстановите утилиты вне списка пакетов вручную.'));
  }
  if(r.ports.some(p=>!portOK(p))){
   tips.push(flow.id||flow.draft?t('Inspect the service and its files on this port. A retry keeps the original port.',
    'Проверьте службу и её файлы на этом порту. Повтор сохранит исходный порт.'):
    r.ports.some(p=>p.state==='unknown')?t('Could not inspect sockets. Resolve the cause and check again.','Не удалось проверить сокеты. Устраните причину и повторите проверку.'):
    t('Choose a free port without stopping existing services.','Выберите свободный порт, не останавливая работающие службы.'));
  }
  const sockets=[...new Set(r.checked.map(listener))];
  if(r.ports.some(p=>p.firewall==='restricted'))
   tips.push(t('Review inbound rules on the VPS.','Проверьте входящие правила на VPS.'));
  if(r.ports.some(p=>p.firewall==='unknown'))
   tips.push(t('UFW is inactive, unavailable or could not be read. Inbound access is unconfirmed.',
    'UFW выключен, недоступен или его правила не удалось прочитать. Входящий доступ не подтверждён.'));
  return `<section class="stack inspection" id="vpn-inspection">
   <div class="split"><h3 class="row ${good?'accent':'error'}" role="status">${icon(good?'check':'pulse')}${good?
    flow.auto?t('Ready for trials','Можно начать испытания'):t('Ready to install','Можно устанавливать'):t('Action needed','Нужны исправления')}</h3>
    ${btn('vpn-recheck',t('Check again','Проверить ещё раз'),'refresh','ghost','',disabled(locked()))}</div>
   <div class="facts">${facts.map(([label,pass])=>`<span class="row ${pass?'':'error'}">
    ${icon(pass?'check':'close',15)}${label}</span>`).join('')}</div>
   <div class="sockets">
    <small>${t('Port','Порт')}</small><small>${sockets.length===1?sockets[0]:t('Sockets','Сокеты')}</small><small>${t('Firewall','Файрвол')} · UFW</small>
    ${r.ports.map((p,i)=>`<b>${esc(p.port)}</b><span class="${portOK(p)?'accent':'error'}">${p.state==='free'?channelLab.free(method(r.checked[i])):portStates()[p.state]}</span>
      <span data-ufw="${p.port}" class="${p.firewall==='restricted'?'error':p.firewall==='allowed'?'accent':'muted'}"><small>${listener(r.checked[i])}</small> <span>${firewalls()[p.firewall]}</span></span>`).join('')}
   </div>
   ${tips.map(text=>`<p>${text}</p>`).join('')}
   ${swap.length?`<div class="stack tight item">
    ${swap.map(({from,to})=>`<div class="split"><b>${from} → ${to.port}</b><small>UFW · ${combined(r.checked)} · ${firewalls()[to.firewall]}</small></div>`).join('')}
    ${btn('vpn-suggest',t('Use free ports and recheck','Выбрать свободные порты и проверить'),'refresh','','',disabled(locked()))}</div>`:''}
   <small>${t('Verify the listed inbound rules on the VPS and at the provider. Waymesh leaves firewalls unchanged.',
    'Сверьте указанные входящие правила на VPS и у провайдера. Waymesh не меняет файрвол.')}</small>
   ${canRepair(r)?packageOffer(r):''}
  </section>`;
 }
 function comparable(){
  return flow.setup_id&&flow.role==='direct'&&!flow.id&&!flow.draft&&flow.channels.length<=channelLab.methods.length;
 }
 function trialNote(){
  return `<small>${t('Each test starts one temporary service on this VPS and removes it before the next test. Installation is separate.',
   'Для каждой пробы на VPS запустится временная служба. Перед следующей пробой проверим её удаление. Установка выполняется отдельно.')}</small>`;
 }
 // A combined free result covers either listener. A denied combined rule
 // says nothing about either individual listener, so check them separately.
 function checkedPort(c){
  const {report}=flow;
  for(const r of [...report.extra,report]){
   const i=r.checked.findIndex(other=>other.port===c.port);
   const p=i>=0?r.ports[i]:r.suggested.find(p=>p.port===c.port);
   const socket=i>=0?listener(r.checked[i]):combined(r.checked);
   if(p&&(socket===listener(c)||socket==='TCP + UDP'&&freePort(p)))return p;
  }
 }
 function portHint(c){
  const p=checkedPort(c);
  if(!p)return listener(c)+' · UFW · '+t('Check needed','Нужна проверка');
  const state=p.state==='free'?channelLab.free(method(c)):listener(c)+' · '+portStates()[p.state];
  return `<span class="${freePort(p)?'':'error'}">${state} · UFW · ${firewalls()[p.firewall]}</span>`;
 }
 // Preflight accepts one method per port. Keep separate inventories when
 // sequential trials reuse that number for different outer transports.
 async function checkListeners(f,channels,current){
  const scans=new Map();
  for(const c of channels){
   if(checkedPort(c))continue;
   const socket=listener(c);
   if(!scans.has(socket))scans.set(socket,new Map());
   if(!scans.get(socket).has(c.port))scans.get(socket).set(c.port,c);
  }
  for(const group of scans.values()){
   if(!current())return false;
   const r=await inspect(f,[...group.values()]);
   if(!current())return false;
   if(!platformReady(r))throw Error();
   f.report.extra.unshift(r);
  }
  return true;
 }
 function candidates(){
  const {device,channels}=flow;
  const defaults=channelLab.seed(channels[0].port,!device);
  return flow.auto?defaults:channels.length===1?[channels[0],...defaults.filter(c=>c.method!==method(channels[0]))]:channels;
 }
 function openLab(){
  const f=flow,choices=candidates();
  if(choices.every(checkedPort))return startLab();
  run('preflight',async()=>{
   try{
    if(await checkListeners(f,choices,()=>authorised(f)))startLab();
   }catch{
    if(flow===f)requireLogin();
    throw Error(t('Port check interrupted. Verify the server again.','Проверка портов прервана. Проверьте сервер заново.'));
   }
  });
 }
 function startLab(compact=false){
  const {device,server,ssh_port,report,setup_id}=flow;
  const suggested=report.suggested.filter(p=>freePort(p)&&p.port!==ssh_port&&!reserved(server,p.port,setup_id));
  const choices=candidates().map(c=>({...c,test:freePort(checkedPort(c))}));
  flow.measured=false;
  flow.compact=compact;
  flow.lab=channelLab.create({channels:choices,desktop:!device,uniqueMethod:true,suggested,portHint,
   onEdit:()=>{
    $('#lab-next').innerHTML=trialFooter();
    $('[data-action="vpn-trial"]').outerHTML=trialButton();
   }});
 }
 function trialButton(){
  const all=flow.lab.all();
  return btn('vpn-trial',all?t('Test all','Проверить все'):
   flow.measured?t('Test again','Повторить пробы'):t('Test selected','Проверить выбранные'),
   'pulse','',all?'all':'',disabled(locked()));
 }
 function trialFooter(compact=false){
  let chosen,reason='';
  try{chosen=flow.lab.selected();allowedPorts(chosen)}
  catch(error){reason=error.message}
  const batch=chosen?.length>1;
  const connect=canConnect(flow);
  const action=connect&&!batch?t('Install & connect','Установить и подключить'):t('Install & verify','Установить и проверить');
  if(reason)return `<p>${esc(reason)}</p>`;
  return `${compact?'':`<div class="split lab-target">
   <b>${t('Primary','Основной')} · ${cipher(chosen[0])} · ${esc(chosen[0].port)}</b>
   ${batch?`<small>${t('Backups','Резерв')} · ${chosen.slice(1).map(c=>c.port).join(', ')}</small>`:''}</div>`}
   ${connect&&batch?`<label class="row"><input type="checkbox" name="connectFirst">${t('Connect the first verified channel after Windows approval','Подключить первый проверенный канал после подтверждения в Windows')}</label>`:''}
   <small>${t('Save the selected settings, recheck changed ports and verify both transports after installation.',
    'Сохраним выбранные настройки, повторно проверим изменённые порты и оба транспорта после установки.')}</small>
   <button class="primary" ${disabled(locked())}>${icon('lock')}${action}</button>`;
 }
 function comparison(){
  const summary=flow.compact&&flow.measured&&flow.lab.summary();
  if(summary)return `<div class="split"><h3>${t('Fastest verified option','Самый быстрый из проверенных')}</h3>
    <span class="badge">${icon('server',15)} ${esc(flow.server)}</span></div>
    ${summary}
    ${btn('vpn-lab-details',t('All results and settings','Все результаты и настройки'),'edit')}
    ${trialFooter(true)}`;
  return `<div class="split"><h3>${t('Compare channels','Сравнение каналов')}</h3>
   <span class="badge">${icon('server',15)} ${esc(flow.server)}</span></div>
   ${flow.lab.html()}
   <small>${t('Select only free listeners. Check unknown UFW rules and the provider firewall separately.',
    'Выберите только свободные сокеты. При неизвестном статусе UFW проверьте правила вручную. Отдельно сверьте файрвол провайдера.')}</small>
   ${trialNote()}
   ${flow.lab.preview()}
   <div class="row">
    ${trialButton()}
    ${btn('vpn-close-lab',t('Back to server check','К проверке сервера'),'','ghost')}
   </div>
   <div id="lab-next" class="stack tight">${trialFooter()}</div>`;
 }
 function bind(){if(flow?.lab)flow.lab.bind(root)}
 function wizard(){
  const {step,remove,server,ssh_port,device,fingerprint,key,batch,advanced,report,emergency}=flow;
  const progressStep=step===4&&!readyToInstall(report)?3:step;
  const title=emergency?t('Emergency shutdown of B','Экстренно отключить B'):remove?t('Remove relay','Удаление службы'):
   flow.id||flow.draft?t('Continue installation','Продолжить установку'):isExit(flow)?t('Prepare exit B','Подготовка выхода B'):
   flow.role==='entry'?t('Set up entry A','Настройка входа A'):device?t('Set up another device','Настройка устройства'):
   (batch||advanced)?t('Set up channels','Настройка каналов'):t('Connect your VPS','Подключите свой VPS');
  const labels=[t('Server','Сервер'),t('Identity','Проверка SSH'),...(remove?[t('Removal','Удаление')]:
   [t('Server check','Проверка сервера'),t('Installation','Установка')])];
  const context=step===1?t('Use Debian 12+ or Ubuntu 24.04+ x64 with systemd and root SSH. Check your VPS before installing.',
   'Нужен Debian 12+ или Ubuntu 24.04+ x64 с systemd и доступом root по SSH. Сначала проверим VPS.'):
   `<b>${esc(server)}</b><br>${purpose(flow)} · SSH ${esc(ssh_port)}`;
  let content,submit;
  if(step===1){
   content=`${isExit(flow)?'':`<div class="switch">${choice('role','pc',role(false),!device)}${choice('role','device',role(true),device)}</div>`}
    ${device?`<p>${t('Use a separate port and key for each iPhone, Android device or Mac.','Для каждого iPhone, устройства Android или Mac нужен отдельный порт и ключ.')}</p>`:''}
    ${field('server',isExit(flow)?t('Public IPv4 of exit B','Публичный IPv4 выхода B'):flow.role==='entry'?t('Public IPv4 of entry A','Публичный IPv4 входа A'):
     t('Public VPS IPv4 address','Публичный IPv4-адрес VPS'),server,'placeholder="203.0.113.10" maxlength="15" inputmode="decimal" spellcheck="false"')}
    <small>${t('Private and shared (CGNAT) addresses are unsupported.','Приватные адреса и адреса за CGNAT не поддерживаются.')}</small>
    <div class="switch">${choice('mode','simple',t('Auto','Авто'),flow.auto)}${choice('mode','manual',t('Manual','Вручную'),!flow.auto&&!advanced)}${choice('mode','advanced',t('Advanced settings','Расширенные настройки'),advanced)}</div>
    ${flow.auto?channelLab.preview(channelLab.seed(flow.port,!device)):''}
    ${advanced?chainOptions():''}
    ${ports()}`;
   submit=t('Check SSH fingerprint','Получить отпечаток SSH');
  }else if(step===2&&!fingerprint){
   content=`<p>${t('Your settings are here. Verify SSH again and enter a fresh login.',
    'Настройки сохранены в мастере. Снова сверьте SSH и введите данные для входа.')}</p>`;
   submit=t('Check SSH fingerprint','Получить отпечаток SSH');
  }else if(step===2){
   content=`<h3>${t('Verify the SSH host key','Сверьте ключ SSH-сервера')}</h3>
    <p>${t('Compare every character with the fingerprint in your VPS provider’s console. Stop if they differ.','Сверьте каждый символ с отпечатком в консоли провайдера VPS. При несовпадении остановитесь.')}</p>
    <code class="item pin">${esc(fingerprint)}</code>
    ${flow.id||flow.draft||flow.setup_id?'':`<small>${t('After confirmation, Waymesh saves these settings on this PC so you can continue later. SSH credentials stay private.',
     'После подтверждения Waymesh сохранит настройки на этом ПК, чтобы вы могли продолжить позже. Пароль и SSH-ключ не сохраняются.')}</small>`}`;
   submit=t('Fingerprints match','Отпечатки совпадают');
  }else if(step===3){
   content=`<div class="switch">${choice('method','password',t('Password','Пароль'),!key)}${choice('method','key',t('SSH key','SSH-ключ'),!!key)}</div>
    ${key?`<label>${t('Unencrypted private key for root','Приватный ключ root без пароля')}<textarea required rows="5" spellcheck="false" autocomplete="off" maxlength="65536" id="vps-secret"></textarea></label>`:
     `<label>${t('Root password','Пароль root')}<input type="password" id="vps-secret" required maxlength="4096" autocomplete="off"></label>`}
    ${remove?`${emergency?`<p class="error">${t('Use only if A is lost. Removing B disables this pair and blocks A in Waymesh. The service on A remains. Remove A separately when you recover SSH access.',
      'Только при потере A. Удаление B отключит пару и заблокирует A в Waymesh. Служба на A останется. Удалите её отдельно, когда восстановите SSH.')}</p>`:
      flow.role==='entry'?`<p>${t('After A, remove B separately. B cannot accept another entry.','После A удалите B отдельно. Привязать к нему новый вход нельзя.')}</p>`:''}
     <label class="row error"><input type="checkbox" required><span>${emergency?
      t('Remove B and block A','Удалить B и заблокировать A')+' · '+endpoint(installation(flow.entry_id)):
      t('Remove this service and invalidate all copies of its key.','Удалить эту службу и отозвать все копии её ключа.')}</span></label>`:
     `<p>${t('This check is read-only. The login stays in memory for this setup until you install, cancel or leave.',
      'Проверка ничего не меняет. Данные SSH останутся в памяти до установки, отмены или выхода из мастера.')}</p>`}`;
   submit=emergency?t('Remove B and block A','Удалить B и заблокировать A'):remove?t('Remove relay','Удалить службу'):t('Check server','Проверить сервер');
  }else if(flow.lab){
   content=comparison();
  }else{
   content=inventory(report);
   if(readyToInstall(report)){
    if(isExit(flow))content+=`<p>${t('Checks local listeners on B only. Add A to test the full path.',
     'Проверим только локальные порты B. Добавьте A для проверки всего пути.')}</p>`;
    else if(batch&&canConnect(flow))content+=`<label class="row"><input type="checkbox" name="connectFirst"><span>${t('Connect the first verified channel after Windows approval','Подключить первый проверенный канал после подтверждения в Windows')}</span></label>`;
    else if(canConnect(flow))content+=`<small>${t('After verification, approve the Windows prompt to start the tunnel.','После проверки разрешите запуск туннеля в окне Windows.')}</small>`;
    submit=isExit(flow)?t('Install exit B','Установить выход B'):canConnect(flow)&&!batch?t('Install & connect','Установить и подключить'):t('Install & verify','Установить и проверить');
    if(comparable()){
     if(flow.auto){
      content=inventory(report)+channelLab.preview(channelLab.seed(flow.port,!device))+trialNote();
      submit=t('Test channels','Проверить каналы');
     }
    }
   }
   if(comparable()&&platformReady(report)&&(!device||readyToInstall(report)))
    content+=btn('vpn-open-lab',flow.auto?t('Customize tests','Настроить пробы'):t('Preliminary trials','Предварительные испытания'),'pulse','','',disabled(locked()));
  }
  return `<section class="card pad setup ${flow.lab?'lab-setup':''}"><aside class="stack"><h2>${title}</h2><p>${context}</p>
   <ol class="steps stack muted">${labels.map((label,i)=>`<li class="row" ${i+1===progressStep?'aria-current="step"':''}><span>${i+1<progressStep?icon('check',14):i+1}</span>${label}</li>`).join('')}</ol>${step>1&&!flow.lab?preview():''}</aside>
   <form class="stack" autocomplete="off" data-vps="${step}">${content}
    ${submit?`<button class="primary" ${disabled(locked())}>${remove&&step===3?'':icon(step>=3?'lock':'arrow')}${submit}</button>`:''}
    <div class="row setup-actions">
     ${step>1&&!flow.id&&!flow.draft?btn('vpn-edit',t('Edit settings','Изменить настройки'),'','ghost'):''}
     ${step>1||flow.replace_id||snapshot.installations.length||snapshot.drafts?.length?btn('vpn-cancel',t('Cancel','Отмена'),'','ghost'):''}
    </div></form></section>`;
 }


 // Never place the SSH credential in the view model.
 window.addEventListener('pagehide',()=>{
  const field=$('#vps-secret');
  if(field)field.value='';
  requireLogin();
 });
 window.addEventListener('pageshow',event=>{if(event.persisted&&visible()){paint();refresh()}});
 document.addEventListener('change',event=>{
  if(event.target.id==='vpn-pool-add'&&!busy&&!modal.open)action('vpn-pool-add',event.target.value);
  const field=event.target;
  if(!flow||busy||locked()||!field.closest('form[data-vps]'))return;
  if(field.name==='linkRole')action('vpn-link',field.value);
  if(field.name==='exit_id')action('vpn-exit',field.value);
  if(['approvePackages','refresh_indexes'].includes(field.name)){
   const {elements}=field.form;
   $('[data-action="vpn-dependencies"]').disabled=!elements.approvePackages.checked||
    !flow.report.indexes&&!elements.refresh_indexes.checked;
  }
 });
 document.addEventListener('input',event=>{
  const field=event.target;
  if(field.id==='vpn-search'||field.id==='vpn-filter'){
   if(field.id==='vpn-search')query=field.value;else filter=field.value;
   offset=0;$('#vpn-rows').innerHTML=rows();return;
  }
  if(!flow||!field.closest('form[data-vps="1"]'))return;
  const row=field.closest('[data-plan]');
  if(row||field.name==='protocol'||field.name==='cipher'){
   const channel=flow.channels[row?+row.dataset.plan:0];
   if(field.name==='port')channel.port=field.value;
   if(field.name==='protocol'||field.name==='cipher'){
    channel.method=field.value;
    if(field.name==='protocol')paint();
    for(const preset of document.querySelectorAll('[data-action="vpn-preset"]'))
     preset.setAttribute('aria-pressed','false');
   }
  }else if(['server','port','ssh_port','deviceCipher','source'].includes(field.name)){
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
   const selected=method(r),v1=selected===defaultCipher;
   if(!channelLab.ss.includes(selected)||server!==r.server||port!==r.port||
      format!==(v1?'waymesh-client/v1':'waymesh-client/v2')||
      Object.keys(raw).length!==(v1?4:5)||(!v1&&raw.method!==selected))throw Error();
   const bytes=selected==='2022-blake3-aes-128-gcm'?16:32;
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
 async function run(name,job,onRefresh){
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
    if(await refresh()&&epoch===ownerEpoch)onRefresh?.();
    if(epoch===ownerEpoch)paint();
   }
  }
 }

 // A poll can invalidate a pending retry or pair. Never silently turn a new
 // installation into a retry, or a paired removal into a normal one.
 function validTarget(f){
  if(f.step===1)return true;
  if(pendingChange()||operation!=='trial'&&blocked(f.server))return false;
  if(!f.remove&&!snapshot.relay_available)return false;
  const r=installation(f.id);
  if(f.id){
   if(!r||r.server!==f.server||r.port!==f.port||r.ssh_port!==f.ssh_port||method(r)!==f.channels[0].method||
    (r.role||'direct')!==f.role||r.source!==f.source||r.exit_id!==f.exit_id||r.device!==f.device||
    r.fingerprint!==f.pin)return false;
   if(f.remove)return r.generation===f.generation&&!!f.emergency===paired(r)&&r.entry_id===f.entry_id&&
    (!f.emergency||f.entryGeneration===installation(r.entry_id)?.generation);
   if(!retryable(r))return false;
  }else if(f.draft){
   const plan=snapshot.drafts?.find(d=>d.id===f.draft);
   if(!plan||plan.relay_changed||plan.fingerprint!==f.pin||plan.server!==f.server||plan.ssh_port!==f.ssh_port||
     plan.channels.length!==f.channels.length||plan.channels.some((c,j)=>c.port!==f.channels[j].port||method(c)!==method(f.channels[j])))return false;
   return plan.channels.every(c=>{
    const saved=snapshot.installations.find(r=>r.server===plan.server&&r.port===c.port);
    return !saved||(!saved.removal_pending&&!saved.device&&(saved.role||'direct')==='direct'&&
     saved.ssh_port===plan.ssh_port&&saved.fingerprint===plan.fingerprint&&method(saved)===method(c));
   });
  }else{
   const own=f.setup_id||f.replace_id;
   if(own&&!snapshot.drafts?.some(d=>d.id===own&&d.setup&&!d.relay_changed))return false;
   if(f.channels.some(c=>reserved(f.server,c.port,own))||
    [...snapshot.installations,...(snapshot.drafts||[])].some(i=>i.server===f.server&&
     i.ssh_port===f.ssh_port&&i.fingerprint!==f.pin))return false;
  }
  if(f.role!=='entry')return true;
  const exit=installation(f.exit_id);
  return exit?.source===f.server&&!exit.removal_pending&&(f.id?
   exit.status==='paired'&&exit.entry_id===f.id:availableExit(exit,f.setup_id||f.replace_id));
 }
 function discover(target){
  const {server,ssh_port,port}=target;
  const pinned=target.pin||target.fingerprint||[...snapshot.installations,...(snapshot.drafts||[])]
   .find(r=>r.server===server&&r.ssh_port===ssh_port)?.fingerprint;
  const previous=flow;
  login=null;
  run('discover',async()=>{
   const {fingerprint}=await api('vps/discover',{server,ssh_port});
   if(!visible()||previous!==flow)return;
   if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)||pinned&&pinned!==fingerprint)
    throw Error(t('SSH host key changed or invalid. Stop and verify the VPS with your provider.','Ключ SSH изменился или некорректен. Остановитесь и проверьте VPS у провайдера.'));
   const channels=target.channels||[{port,method:method(target)}];
   flow={...target,role:target.role||'direct',fingerprint,pin:fingerprint,step:2,channels};
  });
 }
 function ipv4(address){
  const parts=address.split('.');
  return parts.length===4&&parts.every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&+x<=255);
 }
 function validatePlan(){
  const server=flow.server.trim(),ssh_port=+flow.ssh_port,source=flow.source.trim();
  const batch=!flow.device&&flow.advanced&&flow.role==='direct';
  const desktop=!flow.device&&flow.role==='direct';
  const single=flow.auto?(desktop?channelLab.auto[0]:defaultCipher):desktop?flow.channels[0].method:flow.deviceCipher??defaultCipher;
  const channels=batch?flow.channels.map(c=>({port:+c.port,method:c.method})):[{port:+flow.port,method:single}];
  const exit=installation(flow.exit_id);
  if(flow.replace_id&&!snapshot.drafts?.some(d=>d.id===flow.replace_id&&d.setup&&!d.relay_changed))
   failure=t('This plan changed or was removed. Cancel to review saved settings.',
    'План изменён или удалён. Нажмите «Отмена», чтобы проверить сохранённые настройки.');
  else if(!ipv4(server))failure=t('Enter a valid IPv4 address.','Введите корректный IPv4-адрес.');
  else if(isExit(flow)&&(!ipv4(source)||source===server))
   failure=t('Use distinct public IPv4 addresses for A and B.','Укажите разные публичные IPv4 для A и B.');
  else if(flow.role==='entry'&&(!availableExit(exit,flow.replace_id)||exit.source!==server))
   failure=t('Use the public IPv4 allowed on the selected exit.','Укажите внешний IPv4, разрешённый на выбранном выходе.');
  else if(blocked(server))failure=t('Retry cleanup before using this VPS.','Повторите очистку перед использованием этого VPS.');
  else if(channels.length<1||channels.length>16||channels.some(c=>!(desktop?channelLab.methods:channelLab.ss).includes(c.method)||!Number.isInteger(c.port)||c.port<1024||c.port>65535))
   failure=t('Choose 1–16 channels on ports 1024–65535.','Выберите от 1 до 16 каналов на портах 1024–65535.');
  else if(new Set(channels.map(c=>c.port)).size!==channels.length||
   channels.some(c=>c.port===ssh_port||reserved(server,c.port,flow.replace_id)))
   failure=t('Choose distinct, unused VPN ports different from SSH.','Выберите разные свободные порты VPN, отличные от SSH.');
  if(failure){flow.expanded=true;paint();return}
  discover({...flow,server,ssh_port,source,port:channels[0].port,channels,batch});
 }
 function requireLogin(){
  login=null;
  if(flow&&flow.step>=2){
   flow.report=flow.fingerprint=flow.lab=null;
   flow.step=2;
  }
 }
 function editSettings(){
  login=null;
  const {server,ssh_port,device,advanced,channels,role,source,exit_id}=flow;
  flow={server,ssh_port,device,advanced,channels,role,source,exit_id,step:1,auto:!advanced&&!!flow.auto,expanded:true,replace_id:flow.setup_id||flow.replace_id,
   port:channels[0].port,deviceCipher:channelLab.ss.includes(channels[0].method)?channels[0].method:defaultCipher};
 }
 async function savePlan(current){
  const {server,ssh_port,fingerprint,channels,role,device,batch,source,exit_id}=current;
  const setup={role,device,batch,...(role==='exit'?{source}:role==='entry'?{exit_id}:{})};
  const replace_id=current.setup_id||current.replace_id;
  try{
   const {id}=await api('vps/save-plan',{server,ssh_port,fingerprint,channels,setup,replace_id});
   if(typeof id!=='string'||!id||id===replace_id)throw new TypeError();
   if(!visible()||current!==flow)return false;
   current.setup_id=id;
   delete current.replace_id;
   return true;
  }catch(error){
   if(flow===current)editSettings();
   throw Error(error.status===409?t('These settings conflict with another plan or installation. Review saved channels before retrying.',
    'Настройки конфликтуют с другим планом или установкой. Перед повтором проверьте сохранённые каналы.'):
    t('Could not confirm the saved settings. Check the plan before retrying.','Сохранение настроек не подтверждено. Проверьте план перед повтором.'));
  }
 }
 function withLogin(name,target){
  const key=flow.key?'private_key':'password';
  target[key]=login;
  const request=api('vps/'+name,target);
  delete target[key];
  return request;
 }
 function validateReport(r,channels,maxSuggestions=channels.length){
  const validPort=p=>Number.isInteger(p.port)&&Object.hasOwn(portStates(),p.state)&&Object.hasOwn(firewalls(),p.firewall);
  const seen=new Set(channels.map(c=>c.port));
  const valid=r&&['debian','ubuntu','unsupported'].includes(r.os)&&
   ['x86_64','systemd','root','paths','space','busy','apt','indexes'].every(key=>typeof r[key]==='boolean')&&
   Array.isArray(r.missing)&&r.missing.every(name=>typeof name==='string')&&
   Array.isArray(r.packages)&&new Set(r.packages).size===r.packages.length&&
   r.packages.every(name=>['iproute2','util-linux','diffutils','findutils','grep'].includes(name))&&
   Array.isArray(r.ports)&&r.ports.length===channels.length&&r.ports.every((p,i)=>validPort(p)&&p.port===channels[i].port)&&
   Array.isArray(r.suggested)&&r.suggested.length<=maxSuggestions&&
   r.suggested.every(p=>validPort(p)&&p.state==='free'&&p.port>=20000&&p.port<=20127&&!seen.has(p.port)&&seen.add(p.port));
  if(!valid)throw new TypeError();
 }
 async function inspect(current,channels=current.channels){
  const {server,ssh_port,fingerprint,source}=current;
  const engine_channels=channels.filter(engine).map(c=>({port:c.port,method:method(c)}));
  const report=await withLogin('preflight',{server,ssh_port,fingerprint,ports:channels.map(c=>c.port),
   ...(engine_channels.length?{engine_channels}:{}),...(isExit(current)?{source}:{})});
  validateReport(report,channels);
  return {...report,checked:channels,extra:[]};
 }
 function checkServer(dependencies,changed=false){
  if(!login||!validTarget(flow))return;
  const current=flow;
  const {server,ssh_port,fingerprint,channels,source}=current;
  const target={server,ssh_port,fingerprint};
  current.report=null;
  run(changed?'plan':dependencies?'dependencies':'preflight',async()=>{
   try{
    if(changed){
     if(!await savePlan(current))return;
     await refresh();
     if(!visible()||current!==flow||!login||offline||snapshot.active_id||!validTarget(current))return;
     operation='preflight';paint();
    }
    if(dependencies){
     const plan_id=current.setup_id||current.draft||current.id;
     const result=await withLogin('dependencies',{...target,plan_id,...dependencies});
     if(result?.ok!==true)throw new TypeError();
     if(!visible()||current!==flow||!login||offline||snapshot.active_id||!validTarget(current))return;
     operation='preflight';paint();
    }
    // A mixed Auto group sharing one port needs both listeners even if
    // its first catalog row happens to use a single socket.
    const both=current.auto&&combined(channelLab.seed(current.port,!current.device))==='TCP + UDP';
    const report=await inspect(current,both?[{port:current.port,method:defaultCipher}]:channels);
    if(!visible()||current!==flow||!login)return;
    current.report=report;
    current.step=4;
   }catch(error){
    if(flow===current)requireLogin();
    if(operation==='dependencies'&&error.status===409)
     throw Error(t('The request was blocked. Review the current plan and check the server again.',
      'Запрос отклонён. Сверьте актуальный план и снова проверьте сервер.'));
    if(operation==='dependencies')throw Error(t('Package installation unconfirmed. Check APT and dpkg before retrying.',
     'Установка пакетов не подтверждена. Перед повтором проверьте APT и dpkg.'));
    if(error.message.startsWith('Confirm the exact SSH SHA256 fingerprint'))
     throw Error(t('SSH host key changed or invalid. Stop and verify the VPS with your provider.','Ключ SSH изменился или некорректен. Остановитесь и проверьте VPS у провайдера.'));
    if(error.message.startsWith('Root login failed.'))
     throw Error(t('Root login failed. Check your password, unencrypted key and SSH policy.',
      'Не удалось войти под root. Проверьте пароль, ключ без пароля и политику SSH.'));
    throw error;
   }
  });
 }
 function authorised(current){
  return visible()&&current===flow&&!!login&&!offline&&!snapshot.active_id&&validTarget(current);
 }
 // A revised plan must be durable and pass a fresh read-only check before
 // any installation. The deployment always uses the replacement ID.
 async function replaceSelection(current,channels,continuing){
  const previous=operation;
  current.channels=channels;
  current.port=channels[0].port;
  current.auto=false;
  current.batch=channels.length>1;
  current.advanced=current.batch||channels[0].method!==defaultCipher;
  current.report=null;
  operation='plan';paint();
  if(!await savePlan(current))return false;
  await refresh();
  if(!authorised(current)||!continuing())return false;
  operation='preflight';paint();
  const report=await inspect(current);
  if(!authorised(current)||!continuing())return false;
  current.report=report;
  operation=previous;
  if(!(previous==='trial'?platformReady(report):readyToInstall(report))){current.lab=null;return false}
  return true;
 }
 function allowedPorts(channels){
  if(channels.some(c=>c.port===flow.ssh_port||reserved(flow.server,c.port,flow.setup_id)))
   throw Error(t('Choose free ports different from SSH.','Выберите свободные порты, отличные от SSH.'));
 }
 function compare(all=false){
  const f=flow;
  if(!f.lab||f.lab.all()!==all||!authorised(f)||!comparable()||!platformReady(f.report))return;
  const declared=new Map();
  let channels;
  try{
   channels=f.lab.tests();
   allowedPorts(channels);
   for(const c of channels)if(!declared.has(c.port)||!engine(c))declared.set(c.port,c);
  }catch(error){failure=error.message;paint();return}
  // A suggestion belongs to a particular inventory window. Switching
  // transports can change that window, so declare those ports explicitly.
  const savedSocket=combined(f.channels),suggestedSocket=combined(f.report.checked);
  const external=channels.some(c=>!f.channels.some(d=>d.port===c.port)&&
   (!f.report.suggested.some(p=>p.port===c.port&&freePort(p))||savedSocket!==suggestedSocket||
    savedSocket!=='TCP + UDP'&&savedSocket!==listener(c)));
  if(f.device&&external&&declared.size!==1){
   failure=t('Choose one device port or use the suggested alternatives.','Выберите один порт устройства или предложенные свободные порты.');
   paint();return;
  }
  const group={done:0,total:channels.length};
  f.measured=false;
  f.lab.invalidate();
  checking=group;
  const current=()=>checking===group&&authorised(f);
  const {server,ssh_port,fingerprint}=f;
  let occupied;
  run('trial',async()=>{
   let refused=false;
   try{
    if(!await refresh()||!current()||snapshot.busy||blocked(server))throw Error();
    if(external&&!await replaceSelection(f,[...declared.values()],current))return;
    if(!await checkListeners(f,channels,current))return;
    if(channels.some(c=>!freePort(checkedPort(c)))){
     refused=true;
     failure=t('Choose free ports or uncheck rows with blocked listeners or UFW rules.',
      'Выберите свободные порты или снимите отметки со строк с занятыми сокетами и ограничениями UFW.');
     return;
    }
    await f.lab.run({all,current,progress:(index,total)=>{group.done=index+1;group.total=total;paint()},
     send:async(channels,index)=>{
      if((snapshot.busy||blocked(server))&&!await refresh())throw Error();
      if(!current()||snapshot.busy||blocked(server))throw Error();
      return withLogin('trial',{server,ssh_port,fingerprint,setup_id:f.setup_id,channels,index});
     }});
    f.measured=true;
   }catch(error){
    if(error instanceof channelLab.PortBusy)occupied=error.message;
    if(f===flow&&visible())throw Error(checking!==group?
     t('Comparison stopped. Check cleanup status before retrying.','Сравнение остановлено. Перед повтором проверьте состояние очистки.'):
     t('Trial interrupted. Check status and confirm cleanup before retrying.',
      'Проба прервана. Перед повтором проверьте состояние и убедитесь, что очистка завершена.'));
   }finally{
    if(flow===f&&(!current()||!f.measured&&f.lab&&!refused))requireLogin();
    if(checking===group)checking=null;
   }
  },()=>{
   if(occupied&&flow===f&&!snapshot.busy&&!blocked(server))failure=occupied;
  });
 }
 function submit(form){
  if(!visible()||locked()||snapshot.active_id||!flow||+form.dataset.vps!==flow.step||
    !form.isConnected||!validTarget(flow))return;
  failure='';
  if(flow.step===1)return validatePlan();
  if(flow.step===2){
   if(!flow.fingerprint)return discover(flow);
   if(!flow.id&&!flow.draft&&!flow.setup_id){
    const current=flow;
    return void run('plan',async()=>{
     if(await savePlan(current)&&flow===current&&current.fingerprint)current.step=3;
    });
   }
   flow.step=3;paint();$('#vps-secret')?.focus();return;
  }
  if(flow.step===3){
   const field=$('#vps-secret');
   if(!field.value||!form.checkValidity())return;
   login=field.value;field.value='';
   if(!flow.remove)return checkServer();
  }else if(!login||!flow.report||!(flow.lab?platformReady(flow.report):readyToInstall(flow.report)))return;
  let channels=flow.channels;
  if(flow.auto&&!flow.lab){startLab(true);return compare()}
  if(flow.lab){
   if(!flow.measured)return;
   try{channels=flow.lab.selected();allowedPorts(channels)}
   catch(error){failure=error.message;paint();return}
  }
  const {server,ssh_port,device,fingerprint,id,remove,role,source,exit_id,entry_id,emergency}=flow;
  const revised=flow.lab&&(flow.batch!==(channels.length>1)||flow.channels.length!==channels.length||
   flow.channels.some((c,i)=>c.port!==channels[i].port||method(c)!==channels[i].method));
  const batch=revised?channels.length>1:flow.batch;
  const port=channels[0].port;
  const connect=!remove&&canConnect(flow)&&(!batch||form.elements.connectFirst?.checked);
  const chain=role==='exit'?{role,source}:role==='entry'?{role,exit_id}:{};
  const target=remove?{id,fingerprint,expected_generation:flow.generation,
   ...(emergency?{emergency_entry_id:entry_id,emergency_entry_generation:flow.entryGeneration}:{})}:{server,ssh_port,device,fingerprint,
   setup_id:flow.setup_id,resume_id:flow.draft||id,
   ...(batch?{channels}:{port,method:channels[0].method,...chain})};
  const firstNew=snapshot.installations.length,current=flow;
  outcome=null;
  const name=remove?'remove':batch?'batch':'install';
  run(isExit(flow)&&!remove?'exit':name,async()=>{
   if(current.lab&&(!await refresh()||!authorised(current)||snapshot.busy))return;
   if(revised){
    try{
     if(!await replaceSelection(current,channels,()=>true))return;
    }catch{
     if(flow===current)requireLogin();
     throw Error(t('Could not confirm the revised settings and ports. No installation started.',
      'Не удалось подтвердить обновлённые настройки и порты. Установка не началась.'));
    }
    if(!authorised(current))return;
    target.setup_id=current.setup_id;
    operation=name;paint();
   }
   const request=withLogin(name,target);
   login=null;
   let result;
   try{result=await request}
   catch(error){
    if(flow===current){
     if(remove||id||flow.draft||flow.setup_id)flow=null;
     else requireLogin();
    }
    if(error.status===409&&!remove)throw Error(t('Check the saved plan, installed channels and relay version before retrying.',
     'Перед повтором сверьте сохранённый план, установленные каналы и версию серверной программы.'));
    throw error;
   }
   if(flow!==current||!visible())return;
   flow=null;
   if(batch){
    if(!Array.isArray(result?.results)||result.results.length!==channels.length)throw new TypeError();
    outcome={server,results:result.results};
    if(current.lab&&snapshot.worker_available&&!members.length){
     const verified=result.results.filter(r=>r.id&&r.status==='ready');
     if(verified.length>=2){members=verified.slice(0,poolLimit).map(r=>r.id);mode='priority'}
    }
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
  const targets=snapshot.installations.filter(checkable).map(r=>r.id);
  let failed=0;
  const current={done:0,total:targets.length};
  checking=current;
  try{
   for(const id of targets){
    if(!visible()||checking!==current||snapshot.active_id||offline||pendingChange()||!checkable(installation(id)))break;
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
 function chooseExit(exit){
  flow.exit_id=exit.id;
  flow.server=exit.source;
  flow.ssh_port=snapshot.installations.find(r=>r.server===exit.source)?.ssh_port||22;
  flow.port=nextPort(flow.server,flow.ssh_port);
 }
 function setLink(value){
  if(flow.role===value)return;
  if(!flow.device){
   if(flow.role==='direct')flow.port=flow.channels[0].port;
   if(value==='direct')flow.channels[0].port=flow.port;
  }
  if(value==='exit')flow.device=false;
  flow.role=value;
  flow.exit_id='';
 }
 function action(name,id){
  if(!visible())return;
  if(name==='vpn-refresh')return void refresh();
  if(name==='vpn-disconnect'&&snapshot?.active_id===id&&!stopping)
   return void run('disconnect',()=>api('vps/disconnect',{id}));
  if(name==='vpn-cancel'){flow=login=null;failure='';paint();return}
  if(name==='vpn-page'){offset=+id;$('#vpn-rows').innerHTML=rows();$('.relays').scrollIntoView();return}
  if(name==='vpn-dismiss'){outcome=null;paint();return}
  if(name==='vpn-stop'){checking=null;paint();return}
  if(name==='vpn-change')return manage(installation(id));
  if(name==='vpn-cleanup')return manage(pendingTrials().find(r=>r.id===id),true);
  if(locked()||!snapshot)return;
  const r=installation(id);
  if(r&&blocked(r.server))return;
  switch(name){
   case 'vpn-open-lab':case 'vpn-trial':case 'vpn-close-lab':case 'vpn-lab-details':
    if(flow?.step!==4||!comparable()||!authorised(flow)||!platformReady(flow.report))return;
    if(name==='vpn-trial')return compare(id==='all');
    if(name==='vpn-lab-details'){flow.compact=false;break}
    if(name==='vpn-open-lab')openLab();else flow.lab=null;
    break;
   case 'vpn-edit':
    if(flow&&flow.step>1&&!flow.id&&!flow.draft)editSettings();
    break;
   case 'vpn-resume':case 'vpn-edit-plan':case 'vpn-forget':{
    const plan=snapshot.drafts?.find(d=>d.id===id);
    if(!plan||snapshot.active_id||name!=='vpn-forget'&&(plan.relay_changed||!knownPlan(plan)||blocked(plan.server)))return;
    if(name==='vpn-forget'){
     if(confirm(t('Forget this plan? Existing services and keys stay in place.',
      'Удалить план? Установленные службы и ключи останутся.')))run('forget',()=>api('vps/forget-plan',{id}));
    }else{
     const {server,ssh_port,channels,fingerprint,setup}=plan;
     outcome=null;
     if(setup){
      const saved={server,ssh_port,channels:structuredClone(channels),fingerprint,setup_id:id,
       source:'',exit_id:'',port:channels[0].port,advanced:setup.batch||setup.role!=='direct'||method(channels[0])!==defaultCipher,...setup};
      if(name==='vpn-edit-plan'){
       flow=saved;editSettings();break;
      }
      discover(saved);
     }else if(name==='vpn-resume')discover({server,ssh_port,channels,fingerprint,device:false,draft:id,batch:true});
    }
    return;
   }
   case 'vpn-link':
    if(flow?.step===1&&flow.advanced&&['direct','entry','exit'].includes(id))setLink(id);
    break;
   case 'vpn-exit':
    if(flow?.step!==1||flow.role!=='entry')return;
    if(availableExit(r,flow.replace_id))chooseExit(r);else flow.exit_id='';
    break;
   case 'vpn-entry':
    if(snapshot.active_id||!availableExit(r)||!snapshot.relay_available)return;
    outcome=null;
    flow=newFlow(!snapshot.worker_available,r,true);
    setLink('entry');chooseExit(r);break;
   case 'vpn-suggest':case 'vpn-recheck':case 'vpn-dependencies':{
    if(!login||!flow?.report||flow.step!==4||snapshot.active_id||!validTarget(flow))return;
    const report=flow.report;
    if(name==='vpn-dependencies'){
     const {approvePackages,refresh_indexes}=$('form[data-vps="4"]').elements;
     if(!canRepair(report)||!approvePackages?.checked||!report.indexes&&!refresh_indexes.checked)return;
     checkServer({packages:report.packages,refresh_indexes:refresh_indexes.checked});
    }else{
     if(name==='vpn-suggest'){
      const updates=replacements(report);
      if(!updates.length)return;
      for(const {from,to} of updates)flow.channels.find(c=>c.port===from).port=to.port;
      flow.port=flow.channels[0].port;
     }
     checkServer(null,name==='vpn-suggest');
    }
    return;
   }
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
    if(id!=='advanced'&&flow.role!=='direct')setLink('direct');
    if(!flow.device){
     if(!flow.advanced)flow.channels[0].port=flow.port;
     else flow.port=flow.channels[0].port;
    }
    flow.advanced=id==='advanced';
    flow.auto=id==='simple';
    break;
   case 'vpn-preset':
    flow.channels=[{port:flow.channels[0].port,method:defaultCipher}];
    while(flow.channels.length<Math.min(16,+id))addChannel();
    break;
   case 'vpn-append':if(flow.channels.length<16)addChannel();break;
   case 'vpn-drop':if(flow.channels.length>1)flow.channels.splice(+id,1);break;
   case 'vpn-all':
    if(!snapshot.active_id)run('all',checkAll);
    return;
   case 'vpn-role':
    if(flow.advanced&&flow.role==='direct'&&flow.device!==(id==='device')){
     if(flow.device)flow.channels[0].port=flow.port;
     else flow.port=flow.channels[0].port;
    }
    flow.device=id==='device';
    break;
   case 'vpn-method':flow.key=id==='key';break;
   case 'vpn-profile':if(usable(r)&&r.device&&r.status==='ready'&&channelLab.ss.includes(method(r)))profile(r);return;
   case 'vpn-download':{
    if(!usable(r)||!r.device||r.status!=='ready'||!channelLab.ss.includes(method(r)))return;
    closeModal();run('export',()=>download(r));return;
   }
   case 'vpn-retry':case 'vpn-remove':case 'vpn-emergency':
    if(!r||snapshot.active_id||name==='vpn-retry'&&(!retryable(r)||!snapshot.relay_available)||
     name==='vpn-remove'&&paired(r)||name==='vpn-emergency'&&!paired(r))return;
    outcome=null;
    discover({...r,remove:name!=='vpn-retry',emergency:name==='vpn-emergency',
     entryGeneration:installation(r.entry_id)?.generation});
    return;
   case 'vpn-probe':
    if(usable(r)&&!snapshot.active_id)run('probe',async()=>{
     await api('vps/probe',{id});
     if(visible())notify(xudp(r)?t('TCP and XUDP authenticated.','Проверка TCP и XUDP пройдена.'):
      t('TCP and UDP authenticated.','Проверка TCP и UDP пройдена.'));
    });
    return;
   case 'vpn-connect':
    if(r&&canConnect(r)&&r.status==='ready'&&!snapshot.active_id)run('connect',()=>api('vps/connect',{id}));
    return;
  }
  failure='';paint();
 }
 return {start,reset,leave,refresh,view,bind,submit,action,validateReport,portStates,firewalls};
})();

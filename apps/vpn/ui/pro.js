// Public, versioned owner draft. Only the separate SSH adapter may act on it.
const proBoard=(()=>{
 const cascade=method=>channelLab.info(method)?.cascade;
 const methods=direct=>channelLab.methods.filter(m=>direct||cascade(m)).map(m=>[m,channelLab.label(m)]);
 const modes=()=>({
  quality:t('Quality','Качество'),priority:t('Priority','Приоритет'),round_robin:t('Rotation','Ротация')
 });
 const hints=()=>({
  quality:t('Switch after three checks with at least 20 ms and 20% lower latency.','Переключаться после трёх проверок с выигрышем от 20 мс и 20% по задержке.'),
  priority:t('Use the first available channel. Return to a higher one after three successful checks.','Выбирать первый доступный канал. Возвращаться к более приоритетному после трёх успешных проверок.'),
  round_robin:t('Rotate at least 60 seconds apart, sooner on failure.','Менять каналы по очереди не чаще раза в 60 секунд. При отказе переключаться раньше.')
 });
 const roles=()=>({direct:t('Direct','Напрямую'),entry:t('Entry A','Вход A'),exit:t('Exit B','Выход B')});
 const actions=()=>({
  create:t('Create','Создать'),resume:t('Resume','Продолжить'),verify:t('Verify','Проверить'),
  keep:t('Keep','Оставить'),blocked:t('Blocked','Блокировка')
 });
 const id=()=>crypto.randomUUID();
 const disable=flag=>flag?'disabled':'';
 const by=(list,key)=>list.find(item=>item.id===key);
 const named=item=>cleanName(item?.name||item?.value||t('Untitled','Без названия'));
 const name=item=>displayName(named(item));
 const host=key=>by(plan.hosts,key);
 const channel=key=>by(plan.channels,key);
 const group=key=>by(plan.groups,key);
 const main=()=>plan.rules.find(r=>r.kind==='default');
 const editBtn=(kind,item)=>ib('pro-'+kind,t('Edit ','Изменить ')+named(item),'edit',item.id);
 const add=(kind,label,disabled=false,value='',cls='')=>btn('pro-'+kind,label,'plus',cls,value,disable(disabled));
 const adapter=()=>typeof proDeploy!=='undefined'?proDeploy:null;
 let plan,version,review,conflict,editor,showReview=false,pending=false,selected='',issue='',ticket=0;
 let inventory,uncertain=false;
 const trials=()=>inventory?.trial_pending||[];
 const changes=()=>inventory?.installations.filter(r=>r.change_pending)||[];
 const blocked=()=>uncertain||changes().length>0||trials().some(r=>plan.hosts.some(h=>r.server===h.server));
 const idle=()=>inventory?.busy===false&&!inventory.active_id&&['disconnected','failed'].includes(inventory.connection);
 const stepFor=c=>review?.steps.find(s=>s.channel_id===c?.id);
 const dirty=()=>pending;
 function confirmDiscard(){
  return !pending||confirm(t('Discard unsaved Pro changes?','Отменить несохранённые изменения в «Профи»?'));
 }
 function close(){
  ticket++;editor=null;adapter()?.reset();
 }
 function reset(){
  close();plan=review=version=conflict=null;showReview=pending=false;selected=issue='';
  inventory=null;uncertain=false;
 }
 function snapshotOK(s){
  return Number.isInteger(s?.version)&&s.version>=0&&s.plan?.schema===1&&
   ['hosts','channels','groups','rules'].every(k=>Array.isArray(s.plan[k])&&s.plan[k].every(item=>typeof item?.id==='string'))&&
   s.plan.groups.every(g=>Array.isArray(g.channels));
 }
 function adopt(snapshot){
  if(!snapshotOK(snapshot))throw Error(t('Could not load the saved draft.','Не удалось загрузить сохранённый черновик.'));
  plan=snapshot.plan;version=snapshot.version;pending=false;conflict=review=null;issue='';
  if(!group(selected))selected='';
 }
 async function failed(error,epoch){
  if(epoch!==ownerEpoch)throw error;
  review=null;
  if(error.status===409){
   const fresh=await api('pro').catch(e=>{if(epoch!==ownerEpoch)throw e});
   if(snapshotOK(fresh)&&fresh.version!==version){
    conflict=fresh;
    issue=t('Another tab changed the draft. Choose which version to keep.','Черновик изменён в другой вкладке. Выберите, какую версию оставить.');
    return;
   }
  }
  issue=pending?t('Draft not saved. Your edits are still in this tab.','Черновик не сохранён. Ваши правки остались в этой вкладке.'):
   t('Could not review the plan. Retry before continuing.','Не удалось сверить план. Повторите проверку.');
 }
 function reviewOK(next){
  return next?.saved===true&&next.version===version&&typeof next.valid==='boolean'&&
   Array.isArray(next.issues)&&next.issues.every(i=>typeof i?.path==='string'&&typeof i.message==='string')&&
   Array.isArray(next.steps)&&next.steps.every(s=>typeof s?.channel_id==='string')&&
   Array.isArray(next.extra)&&Array.isArray(next.preview);
 }
 async function status(){
  const epoch=ownerEpoch;
  const state=await api('vps').catch(e=>{if(epoch!==ownerEpoch)throw e});
  inventory=channelLab.statusOK(state)?state:null;
  if(inventory?.busy===false)uncertain=false;
 }
 async function inspect(){
  if(pending||conflict)return;
  const epoch=ownerEpoch;
  review=null;
  await status();
  try{
   const next=await api('pro/review',{version});
   if(!reviewOK(next))throw Error();
   review=next;issue='';
  }catch(error){await failed(error,epoch)}
 }
 async function enter(){
  if(!pending){
   adopt(await api('pro'));
   await inspect();
  }
 }
 async function save(expected=version){
  const epoch=ownerEpoch;
  review=null;pending=true;
  if(!conflict||expected===conflict.version){
   try{
    const snapshot=await api('pro',{version:expected,plan});
    if(snapshot.version!==expected+1||!snapshot.plan)throw Error();
    adopt(snapshot);
   }catch(error){await failed(error,epoch)}
   if(!pending)await inspect();
  }
  render();
  return !pending;
 }
 async function apply(next){
  if(editor?.position!==undefined){
   const list=next[editor.list],at=list.findIndex(item=>item.id===editor.key);
   if(at>=0)list.splice(editor.position,0,...list.splice(at,1));
  }
  closeModal();
  plan=next;
  return save();
 }
 function order(list,index,delta){
  const to=index+delta;
  if(index>=0&&to>=0&&to<list.length)[list[to],list[index]]=[list[index],list[to]];
 }
 const canRun=()=>!pending&&!conflict&&idle()&&!blocked()&&review?.saved&&review.version===version&&review.valid&&
  !review.issues.length&&review.steps.length===plan.channels.length&&review.steps.length&&
  review.steps.every(step=>['create','resume','verify','keep'].includes(step.action));
 async function open(kind,key,lab){
  const remote=['deploy','connect'].includes(kind);
  if(!adapter()||pending||conflict||remote&&!showReview)return;
  if(remote){
   const before=JSON.stringify(review);
   await inspect();render();
   if(before!==JSON.stringify(review)){
    notify(t('The plan changed. Review it again.','План изменился. Проверьте его ещё раз.'));
    return;
   }
   if(!canRun()||kind==='connect'&&!review.connection)return;
  }else if(!host(key)?.server)return;
  const turn=++ticket;
  const isCurrent=()=>turn===ticket&&!!session&&page==='pro'&&!isGuest();
  const ctx={
   ...structuredClone({host:host(key),plan,review,version}),isCurrent,reviewOK,lab,
   canTest:()=>idle()&&!blocked()&&inventory.relay_available,
   markUncertain(){
    if(isCurrent()){uncertain=true;inventory=null;render()}
   },
   async refreshStatus(){
    if(!isCurrent())return false;
    await status();
    if(!isCurrent())return false;
    render();
    return !!inventory&&idle()&&!changes().length&&!trials().some(r=>r.server===host(key).server);
   },
   publishReview(next){
    if(!isCurrent()||pending||conflict||!next?.saved||next.version!==version)return;
    review=structuredClone(next);
    ctx.review=structuredClone(next);
    render();
   },
   async updateHost(patch){
    if(!isCurrent()||!host(key)||pending||conflict)return false;
    const dest=host(key);
    if(patch.fingerprint!==undefined)dest.fingerprint=patch.fingerprint;
    if(patch.zone!==undefined){
     dest.zone=patch.zone||'';
     dest.zone_source=dest.zone?patch.zone_source:'';
    }
    const saved=await save();
    if(!isCurrent())return false;
    Object.assign(ctx,structuredClone({host:host(key),plan,review,version}));
    return saved&&!!review&&(kind!=='lab'||ctx.canTest());
   },
   async finish(){
    if(!isCurrent())return;
    closeModal();await inspect();render();
   }
  };
  return adapter().open(kind,ctx);
 }
 function operations(){
  if(idle()&&!uncertain&&!changes().length&&!trials().length)return '';
  const refresh=btn('pro-status',t('Refresh status','Обновить статус'),'refresh');
  const pendingRow=(row,recovery)=>`<div class="split">
   <b>${esc(row.server)}:${esc(row.port)} · ${recovery?t('Change pending','Изменение не завершено'):t('Cleanup pending','Ожидает очистки')}</b>
   ${btn(recovery?'pro-reconcile':'pro-cleanup',recovery?t('Recover channel','Восстановить канал'):t('Retry cleanup','Повторить очистку'),
    'shield','',row.id,disable(!idle()||recovery&&!inventory.relay_available))}</div>`;
  return `<section class="card boardtop stack p-warning" role="status">
   <div class="split"><strong>${uncertain==='change'?t('Change unconfirmed. Refresh status before continuing.','Изменение не подтверждено. Обновите статус перед продолжением.'):
    uncertain?t('Trial cleanup pending. Refresh status before continuing.','Очистка после испытаний не подтверждена. Обновите статус перед продолжением.'):
    !inventory?t('VPS status unavailable.','Не удалось получить состояние VPS.'):
    inventory.busy?t('Operation in progress. Refresh when it finishes.','Операция выполняется. Обновите статус после завершения.'):
    !idle()?t('Disconnect in VPN and refresh status here.','Отключите туннель во вкладке VPN и обновите статус здесь.'):
    t('Resolve interrupted operations before deployment.','До деплоя завершите прерванные операции.')}</strong>${refresh}</div>
   ${trials().map(r=>pendingRow(r,false)).join('')}${changes().map(r=>pendingRow(r,true)).join('')}
  </section>`;
 }
 // Keep step and installation ID must both still match before showing SSH login.
 async function manage(kind,key){
  const previous=review,expected=version;
  if(kind==='change'){
   await inspect();
   render();
  }else await status();
  const s=review?.steps.find(step=>step.channel_id===key);
  const record=kind==='cleanup'?by(trials(),key):kind==='reconcile'?by(changes(),key):by(inventory?.installations||[],s?.installation_id);
  if(!idle()||!record)throw Error(t('Refresh status and disconnect the tunnel first.','Обновите статус и отключите туннель.'));
  let pro;
  if(kind==='change'){
   const c=channel(key),h=host(c?.host_id);
   if(!canRun()||s?.action!=='keep'||JSON.stringify(previous)!==JSON.stringify(review)||record.changeable!==true||
    record.pro_managed!==true||record.device!==false||!Number.isSafeInteger(record.generation)||record.generation<1||
    !['direct','entry'].includes(record.role)||record.role!==c?.role||record.port!==c.port||s.host_id!==h?.id||s.role!==c.role||
    record.method!==c.method||!channelLab.info(c.method)||record.server!==h?.server||record.ssh_port!==h.ssh_port||record.fingerprint!==h.fingerprint||
    (c.role==='entry'&&s.exit_id!==record.exit_id))
    throw Error(t('Review the saved channel again before editing.','Перед изменением снова сверьте сохранённый канал.'));
   pro={version,channel_id:key,action:'keep'};
  }
  const turn=++ticket;
  const current=()=>turn===ticket&&version===expected&&!!session&&!isGuest()&&page==='pro';
  const started=()=>{uncertain=kind==='cleanup'?'trial':'change';inventory=null;render()};
  const done=async()=>{
   if(page!=='pro'||modal.open||busy||isGuest()||!session)return;
   await perform(async()=>{
    if(pending||conflict||version!==expected)await status();
    else await enter();
    render();
   });
  };
  void (kind==='cleanup'?channelLab.cleanup:channelLab.edit)({record,pro,current,started,done});
 }
 function warning(){
  if(!issue)return '';
  const count=p=>`${p.hosts.length} VPS · ${p.channels.length} ${t('channels','кан.') } · ${p.groups.length} ${t('pools','пул.')}`;
  return `<section class="card boardtop stack p-warning"><strong role="alert">${esc(issue)}</strong>
   ${conflict?`<div class="p-versions">
    <div><p>${t('This tab','Эта вкладка')} · v${esc(version)}</p>${count(plan)}</div>
    <div><p>${t('Saved','Сохранено')} · v${esc(conflict.version)}</p>${count(conflict.plan)}</div>
    </div><div class="row">${btn('pro-reload',t('Load saved version','Загрузить сохранённую'),'refresh')}
    ${pending?btn('pro-overwrite',t('Replace saved version','Заменить сохранённую'),'','danger'):''}</div>`:
    btn('pro-retry',pending?t('Retry save','Повторить сохранение'):t('Retry review','Сверить ещё раз'),'refresh')}
   </section>`;
 }
 function view(){
  if(!plan)return '';
  const status=pending?t('Unsaved changes','Есть несохранённые изменения'):
   t('Draft on this PC','Черновик на этом ПК')+' · v'+version;
  const count=review?.issues.length;
  return `<section class="pro stack wrap"><div class="split">
   <div class="stack tight"><h1>${showReview?t('Review changes','План изменений'):t('My network','Моя сеть')}</h1>
   <p class="row">${icon(pending?'edit':'check',16)}${esc(status)} · ${t('Windows','Windows')}</p></div>
   <div class="row">${showReview?
    btn('pro-board',t('Edit network','К схеме'),'edit')+btn('pro-retry',t('Refresh','Обновить'),'refresh','', '',disable(!!conflict)):
    add('host',t('Add VPS','Добавить VPS'),plan.hosts.length>=64,'',plan.hosts.length?'':'primary')+
    btn('pro-review',t('Review plan','Сверить план')+(count&&plan.hosts.length?' · '+count:''),'shield',plan.hosts.length?'primary':'','',disable(!plan.hosts.length||pending||conflict))}
   </div></div>
   ${operations()}${warning()}
   ${showReview?reviewView():`<div class="p-layout"><div class="stack">${diagram()}${servers()}</div>
    <aside class="stack">${groups()}${rules()}</aside></div>`}
  </section>`;
 }
 function servers(){
  return `<section class="card"><div class="boardtop split"><h2 class="row">${t('Servers','Серверы')} <span class="counter">${plan.hosts.length}</span></h2>
   <small>${t('IP registration country can differ from the server location.','Страна регистрации IP может отличаться от местоположения VPS.')}</small></div>
   ${plan.hosts.map(h=>{
    const locked=!adapter()||!h.server||pending||conflict;
    return `<div class="p-server p-row">
     <div class="p-title"><span class="tile">${icon('server')}</span><div><b>${name(h)}</b><small>${esc(h.server||'—')}:${esc(h.ssh_port)}</small></div></div>
     <div><b>${h.zone?displayName(h.zone):t('Unknown','Не определено')}</b>
     <small>${h.zone_source==='manual'?t('Manual','Вручную'):t('IP zone','Зона по IP')}</small></div>
     <div class="row">${btn('pro-access',t('Check SSH','Проверить SSH'),h.fingerprint?'shield':'lock',h.fingerprint?'':'p-strong',h.id,disable(locked))}
     ${btn('pro-key',t('SSH key','SSH-ключ'),'','',h.id,disable(locked))}
     ${ib('pro-zone',t('Check IP zone','Уточнить зону по IP'),'globe',h.id,locked)}
     ${editBtn('host',h)}</div></div>`;
   }).join('')||`<p class="p-row">${t('Add one or several public IPv4 addresses. Confirm each SSH fingerprint independently.','Добавьте один или несколько публичных IPv4. Сверьте каждый отпечаток SSH по независимому каналу.')}</p>`}
   </section>`;
 }
 function node(c,readonly=false){
  const h=host(c.host_id);
  return `${readonly?'<div class="p-node">':`<button type="button" class="p-node" data-action="pro-channel" data-value="${esc(c.id)}">`}
   <span class="tile">${icon('server',19)}</span><span class="grow">
    <small>${esc(roles()[c.role]||'—')}${h?.zone?' · '+displayName(h.zone):''}</small>
    <b>${name(c)}</b><small>${h?name(h):'—'} · ${esc(c.port)}</small>
    <small>${esc(channelLab.label(c.method))}</small></span>${readonly?'</div>':icon('edit',14)+'</button>'}`;
 }
 const wire=()=>'<span class="p-wire"></span>';
 const end=(pic,text)=>`<span class="p-end"><span class="end-icon">${icon(pic)}</span>${text}</span>`;
 function lane(c,readonly=false){
  const exit=c.role==='entry'?channel(c.exit_id):null;
  if(c.role==='exit')return `<div class="p-lane p-loose"><span>${t('Unpaired exit','Выход без входа')}</span>${wire()}${node(c,readonly)}</div>`;
  const direct=c.role==='direct'&&(readonly||!cascade(c.method)||stepFor(c)?.installation_id);
  const peer=exit?node(exit,readonly):readonly?t('Missing exit B','Нет выхода B'):
   btn('pro-link',t('Link exit B','Связать с B'),'link','p-link',c.id,disable(plan.hosts.length<2));
  return `<div class="p-lane${direct?' p-direct':''}">${end('device',t('This PC','Этот ПК'))}${wire()}${node(c,readonly)}${wire()}
   ${direct?'':peer+wire()}${end('globe',t('Internet','Интернет'))}</div>`;
 }
 function diagram(){
  const active=group(selected);
  const items=active?active.channels.map(channel).filter(Boolean):
   plan.channels.filter(c=>c.role!=='exit'||!plan.channels.some(a=>a.role==='entry'&&a.exit_id===c.id));
  const blank=!plan.hosts.length;
  return `<section class="card"><div class="split boardtop">
    <h2>${t('Channel map','Схема каналов')}</h2><div class="row">
    ${plan.groups.length?`<select id="pro-group" class="group" aria-label="${t('Show pool','Показать пул')}">${options([['',t('All channels','Все каналы')]],selected)}${groupOptions(plan.groups,selected)}</select>`:''}
    ${add('channel',t('Channel','Канал'),blank||!inventory||plan.channels.length>=128)}</div></div>
    <div class="p-map">${items.map(c=>lane(c)).join('')||`<div class="p-empty">
     <div class="row">${icon('device',30)}${icon('arrow')}${icon('server',30)}${icon('arrow')}${icon('globe',30)}</div>
     <h3>${blank?t('Start by adding a VPS','Сначала добавьте VPS'):t('Create a channel','Создайте канал')}</h3>
     <p>${t('Route directly through one server or pair an entry with a dedicated exit.','Отправляйте трафик через один сервер или свяжите вход с отдельным выходом.')}</p></div>`}</div>
    <div class="foot"><small class="row">${icon('network',16)}${active?esc(modes()[active.mode]||'—')+' · '+t('Pool order','Порядок в пуле'):
     !items.length?t('VPS → Check SSH → Channel → Pool → Review plan','VPS → Проверить SSH → Канал → Пул → Сверить план'):
     t('Select a channel to edit its role, port or protocol.','Нажмите на канал, чтобы изменить роль, порт или протокол.')}</small>
    <small>${t('Draft only','Только черновик')}</small></div></section>`;
 }
 function groups(){
  return `<section class="card"><div class="split boardtop"><h2>${t('Channel pools','Пулы каналов')}</h2>
    ${add('group',t('Pool','Пул'),plan.groups.length>=64)}</div>
    ${plan.groups.map(g=>`<div class="p-row p-pool"><button type="button" class="p-select" aria-pressed="${g.id===selected}" data-action="pro-select" data-value="${esc(g.id)}">
     <span class="tile">${icon('mesh')}</span><span class="grow"><b>${name(g)}</b><small>${esc(modes()[g.mode]||'—')} · ${g.channels.length}/6</small></span>
     ${main()?.group_id===g.id?`<span class="badge">${t('Default','Основной')}</span>`:''}
    </button>${editBtn('group',g)}</div>`).join('')||
    `<p class="p-row">${t('Choose up to six direct or entry channels. Set their order and switching mode.','Соберите до шести прямых или входных каналов. Задайте порядок и режим переключения.')}</p>`}
   </section>`;
 }
 function rules(){
  const domains=plan.rules.filter(r=>r.kind==='domain');
  return `<section class="card"><div class="split boardtop">
    <h2>${t('Routing rules','Правила')}</h2>${add('rule',t('Domain','Домен'),!plan.groups.length||plan.rules.length>=128)}</div>
    <div class="p-row stack"><label>${t('Default Windows pool','Основной пул Windows')}
     <select id="pro-default" ${disable(!plan.groups.length)}>${options([['',t('Choose a pool','Выберите пул')]],main()?.group_id)}${groupOptions(plan.groups,main()?.group_id)}</select></label>
     <small>${t('The saved pool is used only after you connect.','Пул применяется только при явном подключении.')}</small></div>
    ${domains.map(r=>`<div class="p-row split"><div class="grow"><b>${displayName(r.value)}</b><small>→ ${name(group(r.group_id))}</small></div>
     <span class="badge p-preview">${t('Preview','Макет')}</span>${editBtn('rule',r)}</div>`).join('')}
    ${domains.length?`<p class="p-row">${previewNote()}</p>`:''}
   </section>`;
 }
 const previewNote=()=>t('Domain rules are previews only. They do not route Windows traffic.','Правила доменов видны только на схеме и не влияют на трафик Windows.');
 function issueText(i){
  if(!ru)return i.message;
  return ({
   id:'Проверьте уникальность идентификатора.',name:'Задайте имя до 64 символов.',zone:'Проверьте зону и её источник.',
   ssh_port:'Введите порт SSH от 1 до 65535.',server:'Укажите публичный IPv4 вне адресов туннеля, DNS и проверки.',
   duplicate_host:'Используйте уже добавленный VPS.',fingerprint:'Сверьте отпечаток SSH по независимому каналу.',
   host:'Выберите существующий VPS.',port:'Нужен уникальный порт от 1024 до 65535, отличный от SSH.',
   method:'Выберите метод, доступный для этой роли. Для каскада нужен Shadowsocks 2022.',exit:'Выберите выделенный выход B.',source:'Для входа и выхода нужны разные публичные IPv4.',
   role:'Только вход может ссылаться на выход.',pair:'Назначьте выходу ровно один вход.',cycle:'Удалите цикл между серверами.',
   mode:'Выберите режим переключения.',size:'В пуле должно быть от одного до шести каналов.',
   member:'Выберите разные прямые или входные каналы.',group:'Выберите существующий пул.',
   domain:'Нужен уникальный домен без протокола и пути.',rule:'Для Windows нужен один основной пул.',
   default:'Выберите основной пул для Windows.',reserved:'Этот порт уже занят каналом.',
   pin:'Отпечаток SSH не совпадает с сохранённым. Проверьте сервер.',
   conflict:'Проверьте сохранённую службу, связь, шифр и порт VPS. Настройки не совпадают.',
   dependency:'Сначала исправьте настройки выхода.'
  })[i.code]||i.message;
 }
 function issueRow(i){
  const [,kind,index]=/^(hosts|channels|groups|rules)\[(\d+)\]/.exec(i.path)||[];
  const item=kind&&plan[kind][index];
  const edit=item&&i.code==='fingerprint'?btn('pro-access',t('Check SSH','Проверить SSH'),'lock','',item.id,disable(!adapter())):
   item&&item.kind!=='default'?editBtn(kind.slice(0,-1),item):btn('pro-board',t('Edit network','К схеме'),'edit');
  return `<div class="p-row split"><div class="grow">${item&&item.kind!=='default'?`<b>${name(item)}</b> `:''}<p>${esc(issueText(i))}</p></div>${edit}</div>`;
 }
 function reviewView(){
  if(!review)return '';
  const g=group(main()?.group_id);
  const extraAddresses=new Map((inventory?.installations||[]).filter(r=>r.server&&r.port).map(r=>[r.id,r.server+':'+r.port]));
  const steps=review.steps.map((s,i)=>{
   const c=channel(s.channel_id),h=host(s.host_id);
   if(!c)return '';
   return `<div class="p-row p-step">
    <span class="p-index">${i+1}</span><div><b>${name(c)}</b><small>${esc(roles()[c.role]||'—')}
     ${s.depends_on?' → '+name(channel(s.depends_on)):''}</small></div>
    <div>${h?name(h):'—'}<small>${esc(h?.server||'—')}:${esc(c.port)}</small></div>
    <div>${esc(channelLab.label(c.method))}<small>${t('Port','Порт')} · ${channelLab.socket(c.method)}</small></div>
    <span class="row"><span class="badge" data-status="${esc(s.action)}">${esc(actions()[s.action]||'—')}</span>
    ${editLive(c)}</span>
   </div>`;
  }).join('');
  return `<div class="p-layout"><div class="stack">
   ${review.issues.length?`<section class="card"><h2 class="boardtop error">${t('Resolve before deployment','Исправьте до деплоя')} · ${review.issues.length}</h2>
    ${review.issues.map(issueRow).join('')}</section>`:''}
   ${g?diagramForGroup(g):''}
   <section class="card"><div class="boardtop split"><h2>${t('Service changes','Изменения служб')}</h2>
    <small>${t('Compared with local records','Сверка с локальными записями')}</small></div>
   ${steps||`<p class="p-row">${t('Add a channel to get started.','Сначала добавьте канал.')}</p>`}
   ${review.steps.some(s=>s.action==='keep')?`<p class="p-row">${t('Kept services will be checked without reinstalling.','Службы с пометкой «Оставить» проверим без переустановки.')}</p>`:''}</section>
   ${review.extra.length?`<section class="card"><h2 class="boardtop">${t('Outside this plan','Вне плана')} · ${review.extra.length}</h2>
    <div class="p-row stack"><p>${t('Check these services manually. Nothing will be removed.','Сверьте эти службы вручную. Ничего не будет удалено.')}</p>
    ${review.extra.map(key=>`<div class="split">${extraAddresses.has(key)?`<b>${esc(extraAddresses.get(key))}</b>`:''}<code>${esc(key)}</code></div>`).join('')}</div></section>`:''}
   </div>
   <aside class="card stack pad p-review"><h2>${t('Deployment order','Порядок применения')}</h2>
    <ol class="p-checks">
     <li><b>${t('Confirm SSH access','Подтвердить доступ по SSH')}</b><p>${t('Check host keys and server prerequisites before installation.','Сверьте отпечатки и проверьте готовность серверов до установки.')}</p></li>
     <li><b>${t('Prepare channels','Подготовить каналы')}</b><p>${t('Prepare dedicated exits before their entries. Leave other services untouched.','Сначала выходы B, затем входы A. Остальные службы остаются на месте.')}</p></li>
     <li><b>${t('Verify routes','Проверить маршруты')}</b><p>${t('Check TCP and UDP via each direct channel or entry.','Проверьте TCP и UDP через каждый прямой канал или вход.')}</p></li>
    </ol>
    ${review.preview.length?`<div class="p-callout"><b>${t('Preview only','Только макет')}</b>
     <p>${previewNote()}</p>${review.preview.map(key=>`<small>${displayName(by(plan.rules,key)?.value||'')}</small>`).join('')}</div>`:''}
    ${btn('pro-deploy',t('Deploy','Деплой'),'arrow','primary','',disable(!adapter()||!canRun()))}
    <small>${t('Deploying does not connect Windows. Connecting requires separate consent.','Деплой не подключает Windows. Для подключения нужно отдельное подтверждение.')}</small>
    ${review.connection?btn('pro-connect',t('Connect Windows','Подключить Windows'),'shield','','',disable(!adapter()||!canRun())):''}
   </aside></div>`;
 }
 function diagramForGroup(g){
  return `<section class="card"><div class="boardtop split"><h2>${t('Default pool','Основной пул')} · ${name(g)}</h2>
    <span class="badge p-mode">${esc(modes()[g.mode]||'—')}</span></div>
    <div class="p-map">${g.channels.map(channel).filter(Boolean).map(c=>lane(c,true)).join('')}</div>
    <div class="foot"><small>${esc(g.channels.length===1?t('One channel, no failover.','Один канал, без резерва.'):hints()[g.mode]||'')}</small></div></section>`;
 }
 const input=(key,title,value='',attrs='')=>`<label>${esc(title)}<input name="${key}" value="${esc(value)}" maxlength="64" ${attrs}></label>`;
 const select=(key,title,values,value)=>`<label>${esc(title)}<select name="${key}">${options(values,value)}</select></label>`;
 const pick=list=>list.map(item=>[item.id,named(item)]);
 const removeBtn=()=>editor.key?btn('pro-delete',t('Delete from draft','Удалить из плана'),'','danger'):'';
 const saveBtn=()=>t('Save draft','Сохранить в план');
 function position(list,key){
  const i=editor.position??list.findIndex(item=>item.id===key);
  return i>=0&&list.length>1?`<div class="row" id="pro-position"><small>${t('Position in draft','Позиция в плане')} · ${i+1}/${list.length}</small>
   ${ib('pro-up',t('Move up','Выше'),'up','',!i)}${ib('pro-down',t('Move down','Ниже'),'down','',i===list.length-1)}</div>`:'';
 }
 const validIP=server=>server.split('.').length===4&&server.split('.').every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&+n<=255);
 const zoneQueries=new WeakMap();
 function lookupZone(row,server){
  const cached=zoneQueries.get(row);
  if(cached?.server===server)return cached.result;
  const result=api('pro/zone',{server}).then(r=>r?.source==='registry'&&/^[A-Z]{2}$/.test(r.zone)?r.zone:'').catch(()=>'');
  zoneQueries.set(row,{server,result});
  return result;
 }
 // Show registry hints as placeholders. Only text explicitly entered by
 // the owner is a manual label. Never overwrite it with a late reply.
 const autoZone=()=>t('Auto','Авто');
 modal.addEventListener('input',event=>{
  const row=event.target.closest('.p-host-inputs');
  if(!row||!['server','zone'].includes(event.target.name))return;
  const ip=row.querySelector('[name=server]'),zone=row.querySelector('[name=zone]');
  const server=ip.value.trim();
  zone.placeholder=autoZone();
  clearTimeout(row.zoneTimer);
  if(zone.value.trim()||!validIP(server))return;
  row.zoneTimer=setTimeout(async()=>{
   if(!row.isConnected)return;
   const value=await lookupZone(row,server);
   if(row.isConnected&&server===ip.value.trim()&&!zone.value.trim())zone.placeholder=value||t('Unknown','Неизвестно');
  },300);
 });
 function hostFields(h={},multiple=false){
  const manual=h.zone_source==='manual';
  return `<div class="p-host-inputs">
   ${input('name',t('Server name','Название VPS'),h.name,'placeholder="Oslo"')}
   ${input('server','IPv4',h.server,'placeholder="198.51.100.10" inputmode="decimal" autocomplete="off"')}
   ${num('ssh_port','SSH',h.ssh_port||22,65535)}
   ${input('zone',t('Zone','Зона'),manual?h.zone:'',`placeholder="${esc(!manual&&h.zone||autoZone())}" autocomplete="off"`)}
   ${multiple?ib('pro-drop-host',t('Remove row','Убрать строку'),'close',id()):''}</div>`;
 }
 function hostEditor(key){
  const h=host(key);
  editor={key,list:'hosts'};
  dialog(h?t('Edit VPS','Изменить VPS'):t('Add VPS servers','Добавить VPS'),'pro-host',
   `<div id="pro-host-list" class="stack">${hostFields(h)}</div>
   ${h?`${h.fingerprint?`<div class="stack tight"><small>${t('Saved fingerprint','Сохранённый отпечаток')}</small><code class="wrap">${esc(h.fingerprint)}</code>
     <p>${t('Changing IP or SSH port clears the pin. Confirm it again.','После изменения IP или порта SSH отпечаток нужно подтвердить заново.')}</p></div>`:''}
    ${position(plan.hosts,key)}`:add('append-host',t('Another VPS','Ещё VPS'),plan.hosts.length>=63)}
   <small>${t('Enter a zone or leave it blank to use the IP registration country from the local database.','Укажите зону вручную или оставьте поле пустым. Тогда Waymesh подставит страну регистрации IP из локальной базы.')}</small>`,saveBtn(),removeBtn());
 }
 async function saveHosts(data,next){
  const old=host(editor.key);
  const rows=data.getAll('server').map((raw,i)=>{
   const server=raw.trim(),ssh_port=Number(data.getAll('ssh_port')[i]);
   const name=data.getAll('name')[i].trim()||server;
   if(!name)throw Error(t('Enter a VPS name or address.','Введите имя или адрес VPS.'));
   if(server&&!validIP(server))
    throw Error(t('Enter a valid IPv4 address.','Введите корректный IPv4.'));
   if(server&&next.hosts.some(h=>h.id!==old?.id&&h.server===server))
    throw Error(t('This VPS is already on the board.','Этот VPS уже на доске.'));
   const same=old?.server===server,zone=data.getAll('zone')[i].trim();
   const h={id:old?.id||id(),name,server,ssh_port,fingerprint:same&&old.ssh_port===ssh_port?old.fingerprint:''};
   if(zone){
    h.zone=zone;h.zone_source='manual';
   }else if(same&&old.zone&&old.zone_source!=='manual'){
    h.zone=old.zone;h.zone_source=old.zone_source;
   }
   return h;
  });
  const ips=rows.map(h=>h.server).filter(Boolean);
  if(new Set(ips).size!==ips.length)throw Error(t('Use each VPS address once.','Адреса VPS не должны повторяться.'));
  // A local registry miss leaves the zone editable. Never send an IP off-origin.
  const epoch=ownerEpoch,fields=Array.from($('#pro-host-list').children);
  for(const [i,h] of rows.entries()){
   clearTimeout(fields[i].zoneTimer);
   if(h.server&&!h.zone){
    const zone=await lookupZone(fields[i],h.server);
    if(epoch!==ownerEpoch||!fields[i].isConnected)return;
    if(zone){h.zone=zone;h.zone_source='registry'}
   }
   put(next.hosts,h);
  }
  return apply(next);
 }
 function put(list,item){
  const at=list.findIndex(row=>row.id===item.id);
  if(at<0)list.push(item);else list[at]=item;
 }
 function freePort(h){
  let port=24465;
  while(h&&(h.ssh_port===port||plan.channels.some(c=>c.host_id===h.id&&c.port===port)))port++;
  return port;
 }
 function availableExits(key,hostId){
  return plan.channels.filter(c=>c.role==='exit'&&c.id!==key&&c.host_id!==hostId&&
   !plan.channels.some(other=>other.id!==key&&other.exit_id===c.id));
 }
 function editLive(c,full=false){
  if(c?.role==='exit'||stepFor(c)?.action!=='keep')return '';
  const label=t('Edit on VPS','Изменить на VPS');
  return full?btn('pro-change',label,'edit','p-strong',c.id,disable(!canRun())):
   ib('pro-change',label+' · '+named(c),'edit',c.id,!canRun());
 }
 function channelEditor(key,from){
  const c=channel(key);
  if(!inventory||c&&!channelLab.info(c.method))
   throw Error(t('Refresh VPS status to load available methods.','Обновите статус VPS, чтобы загрузить доступные методы.'));
  if(from&&(!cascade(from.method)||stepFor(from)?.installation_id))return;
  const servers=plan.hosts.filter(h=>h.id!==from?.host_id);
  const h=host(c?.host_id)||servers[0];
  const locked=stepFor(c)?.action==='keep';
  editor={key,list:'channels',from:from?.id,locked};
  const link=from&&availableExits(from.id,from.host_id);
  dialog(from?t('Link exit B','Связать с выходом B'):c?t('Edit channel','Изменить канал'):t('Add channel','Добавить канал'),'pro-channel',
   `${from?`<p>${t('Entry A','Вход A')} · <b>${name(from)}</b> → ${t('Dedicated exit B on another VPS','Выделенный выход B на другом VPS')}</p>
    ${link.length?select('link',t('Exit B','Выход B'),[['',t('Create new','Создать новый')],...pick(link)],''):''}`:''}
   <div id="pro-channel-fields" class="stack">
    ${input('name',t('Channel name','Название канала'),c?.name,`placeholder="${t('Server name by default','По умолчанию — имя VPS')}"`)}
    ${locked?`<div class="p-callout stack tight"><b>${name(h)} · ${esc(c.port)} · ${esc(channelLab.label(c.method))}</b>
     <small>${channelLab.details(c.method)}</small>
     <small>${t('This service is installed. Saving the draft changes its label and order only.','Служба установлена. В плане можно изменить название и порядок.')}</small>
     ${editLive(c,true)}</div>${position(plan.channels,key)}`:`
     <div class="p-field-pair">${select('host_id','VPS',pick(servers),h?.id)}
      ${from?'':select('role',t('Role','Роль'),Object.entries(roles()),c?.role)}</div>
     ${from?'':`<div id="pro-target"></div><div id="pro-auto">${check('auto',t('Auto · channel type','Авто · тип канала'),!c)}</div>`}
     <div class="p-field-pair">${num('port',t('Port','Порт'),c?.port??freePort(h),65535,1024)}
      ${select('method',t('Protocol / cipher','Протокол / шифр'),methods(!from),c?.method)}</div>
     <div id="pro-transport" aria-live="polite"></div>
     <div id="pro-trial-actions" class="row">
      ${btn('pro-trial',t('Preliminary trials','Предварительные испытания'),'pulse','p-strong')}
      ${btn('pro-manual',t('Add backups manually','Добавить резервы вручную'),'plus')}
     </div>${position(plan.channels,key)}`}
   </div>`,saveBtn(),removeBtn());
  if(!locked){
   if(!from)targetOptions(c?.exit_id);
   channelType();
  }
 }
 function channelType(){
  const form=$('form[data-form="pro-channel"]'),fields=form.elements;
  const direct=fields.role?.value==='direct',auto=direct&&fields.auto.checked;
  if(fields.auto)$('#pro-auto').hidden=!direct;
  fields.method.innerHTML=options(methods(direct),fields.method.value);
  fields.method.closest('label').hidden=auto;
  form.querySelector('.primary').textContent=auto?t('Choose automatically','Подобрать автоматически'):saveBtn();
  form.querySelector('.primary').disabled=auto&&!inventory.relay_available;
  $('#pro-trial-actions').hidden=!direct||auto;
  $('#pro-trial-actions [data-action=pro-trial]').disabled=!inventory.relay_available;
  $('#pro-transport').innerHTML=auto?channelLab.preview(channelLab.seed(Number(fields.port.value))):
   `<small>${channelLab.details(fields.method.value)}</small>`;
  fields.method.closest('label').firstChild.textContent=direct?t('Protocol / cipher','Протокол / шифр'):
   t('Shadowsocks 2022 cipher','Шифр Shadowsocks 2022');
 }
 function targetOptions(value){
  const form=$('form[data-form="pro-channel"]');
  const role=form.elements.role.value;
  const exits=availableExits(editor.key,form.elements.host_id.value);
  $('#pro-target').innerHTML=role==='entry'?
   select('exit_id',t('Dedicated exit B','Выделенный выход B'),[['',t('Link later','Связать позже')],...pick(exits)],value):
   role==='exit'?`<p>${t('Pair B with exactly one entry. B cannot join a client pool.','Свяжите B с одним входом. Сам выход в пул не входит.')}</p>`:'';
 }
 function saveChannel(v,next){
  const from=channel(editor.from),link=v.get('link'),h=host(v.get('host_id'));
  const key=link||editor.key||id();
  if(editor.locked){
   const c=by(next.channels,key);
   c.name=v.get('name').trim()||c.name;
   return apply(next);
  }
  if(v.get('role')==='direct'&&v.has('auto'))return startLab(v,'auto');
  if(!link){
   const port=Number(v.get('port')),role=from?'exit':v.get('role');
   if(!h||port===h.ssh_port||plan.channels.some(c=>c.id!==key&&c.host_id===h.id&&c.port===port))
    throw Error(t('Choose a free port on this VPS, separate from SSH.','Выберите свободный порт на этом VPS, отличный от SSH.'));
   if(role==='exit'&&plan.groups.some(g=>g.channels.includes(key)))
    throw Error(t('Remove this channel from its pools first.','Сначала исключите этот канал из пулов.'));
   if(role!=='exit'&&plan.channels.some(c=>c.exit_id===key))
    throw Error(t('Unlink the entry first.','Сначала отвяжите вход.'));
   if(role==='exit'&&plan.channels.some(c=>c.exit_id===key&&c.host_id===h.id))
    throw Error(t('Use different servers for A and B.','Выберите разные VPS для A и B.'));
   const method=v.get('method');
   if(!channelLab.info(method)||role!=='direct'&&!cascade(method))
    throw Error(t('Choose a method for this role.','Выберите метод для этой роли.'));
   const item={id:key,name:v.get('name').trim()||h.name,host_id:h.id,port,method,role};
   if(role==='entry'&&v.get('exit_id'))item.exit_id=v.get('exit_id');
   if(!editor.key&&plan.channels.length>=128)throw Error(t('Channel limit reached.','Достигнут лимит каналов.'));
   put(next.channels,item);
   if(!editor.key&&!from)selected='';
  }
  if(from)put(next.channels,{...from,role:'entry',exit_id:key});
  return apply(next);
 }
 function startLab(v,mode){
  const c=channel(editor.key),h=host(v.get('host_id')),port=Number(v.get('port'));
  if(!adapter()||!h?.server||pending||conflict||editor.locked||v.get('role')!=='direct'||c&&c.role!=='direct')
   throw Error(t('Save a direct channel or a VPS with its IP first.','Сначала сохраните прямой канал или VPS с IP-адресом.'));
  if(blocked())throw Error(t('Resolve pending operations on the board first.','Сначала завершите прерванные операции на доске.'));
  const reserved=[h.ssh_port,...plan.channels.filter(other=>other.host_id===h.id&&other!==c).map(other=>other.port)];
  if(reserved.includes(port))throw Error(t('Choose a port separate from SSH and other channels.','Укажите порт, отличный от SSH и других каналов.'));
  const title=v.get('name').trim()||h.name;
  const existing=plan.groups.find(g=>g.channels.includes(c?.id));
  const poolOptions=select('pool',t('Save channels to','Добавить каналы в'),
   [['',t('New priority pool','Новый пул по приоритету')],...plan.groups.map(g=>[g.id,named(g)+' · '+modes()[g.mode]])],existing?.id);
  return open('lab',h.id,{mode,title,port,method:v.get('method'),reserved,poolOptions,
   save(rows,pool){
    // Clone only after the pin checkpoint has been saved. The existing direct
    // channel retains its ID in every other group; only this pool gains backups.
    const next=structuredClone(plan),keys=[];
    if(rows.some(r=>reserved.includes(r.port)))throw Error(t('Port reserved by SSH or another channel.','Порт занят SSH или другим каналом.'));
    if(next.channels.length+rows.length-Number(!!c)>128)
     throw Error(t('Channel limit reached.','Достигнут лимит каналов.'));
    for(const [i,row] of rows.entries()){
     const key=i===0&&c?c.id:id();
     const name=i?Array.from(title).slice(0,55).join('')+' · '+row.port:title;
     put(next.channels,{id:key,name,host_id:h.id,port:row.port,method:row.method,role:'direct'});
     keys.push(key);
    }
    const g=by(next.groups,pool);
    if(g){
     const at=g.channels.indexOf(keys[0]);
     if(at===-1)g.channels.push(...keys);
     else g.channels.splice(at,1,...keys);
     if(g.channels.length>6)throw Error(t('This pool would exceed six channels. Choose a new pool.','В этом пуле будет больше шести каналов. Выберите новый пул.'));
    }else{
     if(pool||next.groups.length>=64)throw Error(t('Choose an existing pool.','Выберите существующий пул.'));
     next.groups.push({id:id(),name:title,mode:'priority',channels:keys});
    }
    selected=g?.id||next.groups.at(-1).id;
    if(!main()){
     if(next.rules.length>=128)throw Error(t('Rule limit reached.','Достигнут лимит правил.'));
     setMain(next,selected);
    }
    return apply(next);
   }
  });
 }
 function groupEditor(key){
  const g=group(key);
  editor={key,list:'groups',members:g?.channels.slice()||[]};
  dialog(g?t('Edit pool','Изменить пул'):t('Add pool','Добавить пул'),'pro-group',
   `${input('name',t('Pool name','Название пула'),g?.name,'required')}
    ${select('mode',t('Switching mode','Переключение'),Object.entries(modes()),g?.mode)}
    <small id="pro-mode-hint">${esc(hints()[g?.mode||'quality'])}</small>
    <div id="pro-members" class="stack tight"></div>
    ${check('default',t('Default Windows pool','Основной пул Windows'),!main()||main()?.group_id===key)}
    <small>${t('Only new connections switch. Existing connections may break.','На другой канал переходят только новые соединения. Текущие могут оборваться.')}</small>
    ${position(plan.groups,key)}`,saveBtn(),removeBtn());
  members();
 }
 function members(){
  const ids=editor.members;
  const available=plan.channels.filter(c=>['entry','direct'].includes(c.role)&&!ids.includes(c.id));
  $('#pro-members').innerHTML=`<div class="split"><b>${t('Channel order','Порядок каналов')}</b><span class="counter">${ids.length} / 6</span></div>
   ${ids.map((key,i)=>`<div class="row wrap"><span class="grow">${i+1}. ${name(channel(key))}</span>
    ${ib('pro-member-up',t('Move up','Выше'),'up',i,!i)}${ib('pro-member-down',t('Move down','Ниже'),'down',i,i===ids.length-1)}
    ${ib('pro-member-drop',t('Remove from pool','Убрать из пула'),'close',i)}</div>`).join('')}
   ${available.length&&ids.length<6?`<div class="row"><select id="pro-candidate" class="grow" aria-label="${t('Channel','Канал')}">
    ${options(available.map(c=>[c.id,named(c)+' · '+named(host(c.host_id))+':'+c.port]))}</select>
    ${add('member',t('Add','Добавить'))}</div>`:!ids.length?`<p>${t('Add a direct or entry channel first.','Сначала добавьте прямой канал или вход.')}</p>`:''}`;
 }
 function setMain(next,key){
  const rule=next.rules.find(r=>r.kind==='default');
  if(!key)next.rules=next.rules.filter(r=>r.kind!=='default');
  else put(next.rules,{id:rule?.id||id(),kind:'default',group_id:key});
 }
 function ruleEditor(key){
  const r=by(plan.rules,key);
  editor={key,list:'rules'};
  dialog(t('Preview a domain rule','Макет доменного правила'),'pro-rule',
   `<p>${previewNote()}</p>${field('value',t('Domain','Домен'),r?.value,'maxlength="253" placeholder="example.org"')}
    ${select('group_id',t('Pool','Пул'),pick(plan.groups),r?.group_id||main()?.group_id)}
    ${position(plan.rules,key)}`,saveBtn(),removeBtn());
 }
 function submit(kind,v){
  const next=structuredClone(plan);
  const key=editor.key||id();
  switch(kind){
   case 'pro-host':return saveHosts(v,next);
   case 'pro-channel':return saveChannel(v,next);
   case 'pro-group':{
    const name=v.get('name').trim();
    if(!name)throw Error(t('Enter a pool name.','Введите название пула.'));
    put(next.groups,{id:key,name,mode:v.get('mode'),channels:editor.members.slice()});
    if(v.has('default'))setMain(next,key);
    else if(main()?.group_id===key)setMain(next,'');
    break;
   }
   case 'pro-rule':{
    const value=v.get('value').trim().toLowerCase();
    if(!value.includes('.')||/^[\d.]+$/.test(value)||value.split('.').some(p=>!/^([a-z0-9]|[a-z0-9][a-z0-9-]{0,61}[a-z0-9])$/.test(p))||
     next.rules.some(r=>r.id!==key&&r.value?.toLowerCase()===value))
     throw Error(t('Enter a unique domain without a path or protocol.','Укажите уникальный домен без пути и протокола.'));
    put(next.rules,{id:key,kind:'domain',group_id:v.get('group_id'),value});
    break;
   }
   default:return;
  }
  return apply(next);
 }
 function remove(){
  const {key,list}=editor,next=structuredClone(plan);
  if(list==='hosts'&&plan.channels.some(c=>c.host_id===key))
   throw Error(t('Move or remove this server’s channels first.','Сначала перенесите или удалите каналы этого VPS.'));
  if(list==='channels'&&plan.groups.some(g=>g.channels.includes(key)))
   throw Error(t('Remove the channel from its pools first.','Сначала исключите канал из пулов.'));
  if(list==='groups'&&plan.rules.some(r=>r.kind==='domain'&&r.group_id===key))
   throw Error(t('Reassign the domain rules first.','Сначала перенесите правила доменов.'));
  if(!confirm(t('Remove from the draft and clear its links? No remote services will be removed.','Удалить из плана вместе со связями? Службы на VPS останутся на месте.')))return;
  if(list==='groups'&&main()?.group_id===key)setMain(next,'');
  if(list==='channels')for(const c of next.channels)if(c.exit_id===key){c.role='direct';delete c.exit_id}
  next[list]=next[list].filter(row=>row.id!==key);
  return apply(next);
 }
 function change(node){
  if(node.id==='pro-group'){selected=node.value;render();return}
  if(node.id==='pro-default'){
   const next=structuredClone(plan);setMain(next,node.value);perform(()=>apply(next));return;
  }
  if(!editor)return;
  if(node.form?.dataset.form==='pro-channel'&&['method','role','auto'].includes(node.name))channelType();
  if(node.name==='mode')$('#pro-mode-hint').textContent=hints()[node.value];
  if(node.name==='host_id'||node.name==='role'){
   if(!editor.from)targetOptions(node.form.elements.exit_id?.value);
   if(node.name==='host_id'&&!editor.key)node.form.elements.port.value=freePort(host(node.value));
  }
  if(node.name==='link')$('#pro-channel-fields').hidden=!!node.value;
 }
 async function action(a,key){
  switch(a){
   case 'pro-status':if(pending||conflict)await status();else await inspect();break;
   case 'pro-cleanup':case 'pro-reconcile':case 'pro-change':return manage(a.slice(4),key);
   case 'pro-trial':case 'pro-manual':{
    const form=$('form[data-form="pro-channel"]');
    if(form.reportValidity())return startLab(new FormData(form),a==='pro-trial'?'trial':'manual');
    return;
   }
   case 'pro-board':showReview=false;break;
   case 'pro-review':showReview=true;await inspect();break;
   case 'pro-retry':if(pending)return save();await inspect();break;
   case 'pro-reload':
    if(!confirmDiscard())return;
    adopt(await api('pro'));await inspect();break;
   case 'pro-overwrite':
    if(conflict&&pending&&confirm(t('Replace the saved draft in full?','Полностью заменить сохранённый черновик?')))return save(conflict.version);
    return;
   case 'pro-host':return hostEditor(key);
   case 'pro-channel':return channelEditor(key);
   case 'pro-link':return channelEditor('',channel(key));
   case 'pro-group':return groupEditor(key);
   case 'pro-rule':return ruleEditor(key);
   case 'pro-append-host':{
    const area=$('#pro-host-list');
    area.insertAdjacentHTML('beforeend',hostFields({},true));
    area.lastElementChild.querySelector('input').focus();
    $('[data-action=pro-append-host]').disabled=area.childElementCount+plan.hosts.length>=64;
    return;
   }
   case 'pro-drop-host':
    $(`[data-action=pro-drop-host][data-value="${CSS.escape(key)}"]`).closest('.p-host-inputs').remove();
    $('[data-action=pro-append-host]').disabled=false;
    return;
   case 'pro-select':selected=selected===key?'':key;break;
   case 'pro-member':editor.members.push($('#pro-candidate').value);return members();
   case 'pro-member-up':case 'pro-member-down':
    order(editor.members,+key,a==='pro-member-up'?-1:1);return members();
   case 'pro-member-drop':editor.members.splice(+key,1);return members();
   case 'pro-up':case 'pro-down':{
    const list=plan[editor.list];
    editor.position=(editor.position??list.findIndex(item=>item.id===editor.key))+(a==='pro-up'?-1:1);
    $('#pro-position').outerHTML=position(list,editor.key);
    return;
   }
   case 'pro-delete':return remove();
   case 'pro-access':case 'pro-zone':case 'pro-key':case 'pro-deploy':case 'pro-connect':return open(a.slice(4),key);
  }
  render();
 }
 return {action,change,submit,enter,view,reset,close,dirty,confirmDiscard};
})();

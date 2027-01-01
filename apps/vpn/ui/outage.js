// Synthetic owner snapshots only. No signing keys, real people or VPS operations.
// Object identity stands for the exact snapshot, independent of its display number.
const outagePage=(()=>{
 let demo;
 const reset=()=>{demo=null};
 const ready=node=>node.status==='ready'&&node.applied===demo.active;
 const staged=()=>demo.signed!==demo.active;
 const count=(nodes,test)=>nodes.filter(test).length;
 const button=(value,text,pic='',cls='',disabled=false)=>btn('outage',text,pic,cls,value,disabled?'disabled':'');

 function example(){
  const signed={version:1};
  const nodes=Array.from({length:40},(_,i)=>({
   id:i+1,name:(i<10?'IN-':'OUT-')+String(i<10?i+1:i-9).padStart(2,'0'),
   status:'ready',received:signed,applied:signed
  }));
  const pools=[nodes.slice(0,10),nodes.slice(10)];
  const stages=pools.map(pool=>({strategy:'priority',members:pool.map(n=>newMember(n.id))}));
  const group={id:'demo',stages,edges:allPairs({stages})};
  const channels=nodes.map(({id,name})=>({id,name,node:name,tag:name,enabled:true}));
  // A membership edit changes the demo snapshot, not the routing policy.
  return {nodes,pools,signed,active:signed,defer:false,policy:{revision:1,channels,groups:[group]},sequence:0};
 }
 function restore(node){
  node.status='sync';
  node.received=demo.signed;
 }
 function activate(){
  demo.active=demo.signed;
  for(const node of demo.nodes){
   // Already healthy nodes model successful verification and activation.
   if(node.status==='ready'&&node.received===demo.active)node.applied=node.received;
  }
 }
 function change(value){
  const {nodes,pools:[entries,exits]}=demo;
  const drop=node=>{node.status='down'};
  switch(value){
  case 'one':drop(nodes.find(ready));break;
  case 'two':drop(nodes.find(ready));drop(exits.find(ready)||entries.find(ready));break;
  case 'last':
   for(const pool of [entries,exits]){
    const survivor=pool.find(ready);
    pool.filter(n=>n!==survivor).forEach(drop);
   }
   break;
  case 'cut':exits.filter(ready).forEach(drop);break;
  case 'restore':nodes.filter(n=>n.status==='down').forEach(restore);break;
  case 'publish':
   demo.signed={version:demo.signed.version+1};
   for(const node of nodes)if(node.status!=='down')node.received=demo.signed;
   if(!demo.defer)activate();
   break;
  case 'activate':activate();break;
  case 'verify':
   for(const node of nodes){
    if(node.status!=='sync'||node.received!==demo.active)continue;
    node.applied=node.received;
    node.status='ready';
   }
   break;
  case 'retry':break;
  default:{
   const node=nodes.find(n=>n.name===value);
   if(node.status==='down')restore(node);
   else drop(node);
  }
  }
 }

 // Newer actions, navigation and logout all invalidate outstanding responses.
 async function calculate(model,sequence){
  const health=model.nodes.map(n=>({id:n.id,online:ready(n),rtt_ms:20,mbps:100,loss_bp:0}));
  let decision;
  try{
   ({decision}=await evaluate({policy:model.policy,health},model.policy.groups[0].id));
  }catch{
   decision={status:'error'};
  }
  if(model!==demo||model.sequence!==sequence)return;
  model.decision=decision;
  paint();
 }
 function paint(){
  const focus=document.activeElement.closest('[data-action="outage"]')?.dataset.value;
  render();
  if(focus)$('[data-action="outage"][data-value="'+CSS.escape(focus)+'"]')?.focus({preventScroll:true});
 }
 function action(value){
  if(value==='back'){reset();render();return}
  if(value==='open'||value==='reset')demo=example();
  else change(value);
  demo.decision=null;
  paint();
  calculate(demo,++demo.sequence);
 }
 document.addEventListener('change',event=>{
  if(demo&&event.target.id==='o-defer')demo.defer=event.target.checked;
 });

 function pathCard(){
  const {decision,nodes,active,signed}=demo;
  const hop=(pic,name)=>`<span><i>${icon(pic,21)}</i>${name}</span>`;
  let diagram,description;
  if(!decision){
   diagram=t('Calculating…','Расчёт…');
  }else if(decision.status==='routed'){
   const [entry,exit]=decision.path.map(id=>nodes[id-1].name);
   diagram=[hop('device',t('Device','Устройство')),hop('server',entry),hop('server',exit),hop('globe',t('Internet','Интернет'))].join('<i class="wire"></i>');
   description=t('Active on this path','На пути активна')+' v'+active.version;
  }else if(decision.status==='denied'){
   diagram=`<div class="row error">${icon('lock')}${t('No route. Direct access blocked.','Нет маршрута. Прямой выход запрещён.')}</div>`;
   description=t('No active version on a path','Активного пути нет');
  }else{
   diagram=`<div class="row error"><span>${t('Could not calculate the path.','Не удалось рассчитать путь.')}</span>${button('retry',t('Retry','Повторить'),'refresh')}</div>`;
  }
  return `<section class="card pad stack o-path" data-status="${decision?.status||'pending'}" role="status">
   <div class="split"><h2>${t('VPN path','Путь VPN')}</h2>${description?`<span class="badge">${description}</span>`:''}</div>
   <div class="o-flow">${diagram}</div>
   <p>${staged()?t(`Current profiles use v${active.version}. The new user needs v${signed.version}.`,`Действующие профили используют v${active.version}. Новому пользователю нужна v${signed.version}.`):
    t('Each new connection needs one eligible entry and one eligible exit.','Для нового соединения нужны один готовый вход и один готовый выход.')}</p>
  </section>`;
 }
 function ownerCard(){
  const {signed,nodes}=demo;
  const tally=field=>count(nodes,n=>n[field]===signed)+' / '+nodes.length;
  const stat=(label,value)=>`<div><small>${label}</small><b>${value}</b></div>`;
  return `<section class="card pad stack o-owner">
   <div class="split"><h2>${t('Publish settings','Публикация настроек')}</h2>
   ${staged()?button('activate',t('Apply','Применить')+' v'+signed.version,'check','primary'):
    button('publish',t('Add demo user','Добавить пользователя в демо'),'plus','primary')}</div>
   <div class="o-stats">
    ${stat(t('Last signed','Подписана'),'v'+signed.version)}
    ${stat(t('Received','Получили')+' v'+signed.version,tally('received'))}
    ${stat(t('Applied','Применили')+' v'+signed.version,tally('applied'))}
   </div>
   <div class="split"><p>${t('Only the owner’s PC signs snapshots.','Снимки подписывает только ПК владельца.')}<br>${t('No relay majority is needed.','Большинство VPS не требуется.')}</p>
    ${staged()?`<b class="accent">${t('Awaiting activation','Ожидает применения')} · v${signed.version}</b>`:
     `<label class="row tight"><input type="checkbox" id="o-defer" ${demo.defer?'checked':''}>${t('Delay activation','Отложить применение')}</label>`}
   </div>
  </section>`;
 }

 function nodeButton(node){
  const {status,name,received,applied}=node;
  const selected=demo.decision?.path?.includes(node.id);
  const state=status==='down'?t('Offline','Отключён'):status==='sync'?t('Syncing','Синхронизация'):
   selected?t('On path','На пути'):t('Ready','Готов');
  const label=[name,state,t('Applied','Применена')+' v'+applied.version,t('Received','Получена')+' v'+received.version,
   status==='down'?t('Restore','Вернуть'):t('Take offline','Отключить')].join(' · ');
  const pic=status==='down'?'close':status==='sync'?'refresh':selected?'arrow':'check';
  return `<button type="button" class="o-node ${status}${selected?' selected':''}" data-action="outage" data-value="${name}" title="${label}" aria-label="${label}">
   ${icon(pic,15)}<b>${name}</b><span>v${applied.version}${received===applied?'':' → v'+received.version}</span></button>`;
 }
 function poolCard(pool,i){
  return `<section class="stack"><div class="row">
   <h3>${i?t('Exits','Выходы'):t('Entries','Входы')}</h3>
   <span class="counter">${count(pool,ready)} / ${pool.length}</span></div>
   <div class="o-grid">${pool.map(nodeButton).join('')}</div></section>`;
 }
 function view(){
  const {nodes,pools}=demo;
  const [entries,exits]=pools.map(pool=>count(pool,ready));
  const pending=count(nodes,n=>n.status==='sync');
  const mark=(cls,pic,text)=>`<span class="${cls}">${icon(pic,15)}${text}</span>`;
  return `<div class="outage stack">
   <div class="split"><div><div class="row"><h1>${t('Outages & versions','Отказы и версии')}</h1>
   <span class="badge">${t('Simulation','Моделирование')}</span></div>
   <p class="banner">${t('40 sample VPS. Your routes, access and live VPN stay unchanged.','40 учебных VPS. Маршруты, доступ и работающий VPN не изменятся.')}</p></div>
   <div class="row">${button('reset',t('Start over','Начать заново'),'refresh','ghost')}${button('back',t('Back to planner','К маршрутам'),'mesh')}</div></div>
   <div class="cols">${pathCard()}${ownerCard()}</div>
   <section class="card o-map">
    <div class="split boardtop"><h2>${t('VPS failures','Отказы VPS')}</h2><div class="row tight">
     ${button('one',t('Disable 1 VPS','Отключить 1 VPS'),'','',!entries&&!exits)}
     ${button('two',t('Disable 2 VPS','Отключить 2 VPS'),'','',entries+exits<2)}
     ${button('last',t('Keep only 1 + 1','Оставить 1 + 1'),'','',!entries||!exits||entries+exits===2&&!pending)}
     ${button('cut',exits===1?t('Disable last exit','Отключить последний выход'):t('Disable ready exits','Отключить готовые выходы'),'','danger',!exits)}
     ${button('restore',t('Restore all','Вернуть все'),'refresh','',!nodes.some(n=>n.status==='down'))}
    </div></div>
    <div class="o-pools">${pools.map(poolCard).join('')}</div>
    <div class="foot">
     <div class="row o-key">${mark('selected','arrow',t('On path','На пути'))}${mark('ready','check',t('Ready','Готов'))}
      ${mark('down','close',t('Offline','Отключён'))}${mark('sync','refresh',t('Syncing','Синхронизация'))}</div>
     <small>${t('Click a VPS to disable or restore it. Versions show applied → received.','Нажмите на VPS для отключения или возврата. Версии на кнопке — применена → получена.')}</small>
    </div>
    <div class="o-check split${pending?' waiting':''}">
     <div><b>${t('Awaiting checks','Ожидают проверки')} · ${pending}</b>
      <p>${t('Returning VPS need a verified snapshot and a working channel. Matching numbers alone are insufficient.','После возврата VPS проверяем подпись, содержимое и канал. Совпадения номеров версий недостаточно.')}</p>
     </div>
     ${button('verify',staged()?t('Apply the update first','Сначала примените версию'):t('Simulate successful checks','Подтвердить проверки в демо'),'check','primary',!pending||staged())}
    </div>
   </section>
  </div>`;
 }
 return {active:()=>!!demo,view,action,reset};
})();

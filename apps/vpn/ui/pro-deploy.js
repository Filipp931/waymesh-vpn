// One owner dialog, one pinned SSH login and one reviewed channel at a time.
// The server checks every guard under its VPS lock. Never replay a failed request.
const proDeploy=(()=>{
 let flow;
 const by=(list,id)=>list.find(x=>x.id===id);
 const host=f=>f.host||f.ctx.host;
 const step=f=>f.ctx.review.steps[f.index];
 const address=({server,ssh_port})=>({server,ssh_port});
 const target=h=>({...address(h),fingerprint:h.fingerprint});
 const guard=f=>({version:f.ctx.version,channel_id:step(f).channel_id,action:step(f).action});
 const role=()=>({exit:t('Exit B','Выход B'),entry:t('Entry A','Вход A'),direct:t('Direct','Напрямую')});
 const current=f=>flow===f&&f?.ctx.isCurrent();
 const uuid=id=>typeof id==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)&&/[1-9a-f]/.test(id);
 const stale=()=>t('The saved plan or installation records changed. Refresh the review before continuing.',
  'Сохранённый план или журнал установок изменился. Обновите план изменений перед продолжением.');
 class Halt extends Error{}
 function require(ok,reason){if(!ok)throw new Halt(reason||stale())}
 function clearLogin(f){
  f.login=f.report=f.pin=null;
  if(flow!==f)return;
  for(const field of modal.querySelectorAll('form[data-form^=pd-] :is(input,textarea)')){
   field.value='';field.checked=false;
  }
 }
 function reset(){
  if(flow)clearLogin(flow);
  flow=null;
 }
 window.addEventListener('pagehide',()=>{if(flow)closeModal()});
 modal.addEventListener('input',event=>{
  if(flow?.form==='pd-key'&&event.target.name==='public_key')event.target.form.elements.approve.checked=false;
 });
 function panel(f,title,form,body,submit,side){
  require(current(f));
  f.form='pd-'+form;
  dialog(title,f.form,body,submit,side);
  modal.scrollTop=0;
 }
 function identity(f){
  const h=host(f),c=f.channel;
  if(!h||f.kind==='connect')return '';
  return `<div class="p-callout row">
   <span class="tile">${icon('server')}</span><div class="grow stack tight">
    <b>${displayName(h.name)}</b><small>${esc(h.server)} · SSH ${esc(h.ssh_port)}</small>
    ${c?`<b>${role()[c.role]} · ${displayName(c.name)}</b>
    <small>${esc(channelLab.label(c.method))} · ${t('Port','Порт')} ${esc(c.port)} · ${channelLab.socket(c.method)}</small>
    <small>${t('Probes','Проверки')} · ${channelLab.transport(c.method)}</small>`:''}
   </div>${c?`<span class="counter">${f.index+1} / ${f.ctx.review.steps.length}</span>`:''}
  </div>`;
 }
 function wait(f,message){
  const title=f.kind==='deploy'?t('Deployment','Деплой'):f.kind==='connect'?t('Windows tunnel','Туннель Windows'):
   f.kind==='lab'?t('Preliminary trials','Предварительные испытания'):t('SSH access','Доступ по SSH');
  panel(f,title,'wait',
   `<div class="vpn"><div class="row work" role="status">${icon('refresh')}<span class="grow">${esc(message)}</span></div></div>`);
 }
 function message(error,op){
  if(error instanceof Halt)return error.message;
  if(error.status===409)return stale();
  if(error.message?.startsWith('Root login failed.'))return t('Root login failed. Check your password or private key and the SSH policy.',
   'Не удалось войти как root. Проверьте пароль или приватный ключ и настройки SSH.');
  switch(op){
   case 'vps/discover':return t('Cannot read the SSH fingerprint. Check the address and port.','Не удалось получить отпечаток SSH. Проверьте адрес и порт.');
   case 'pro/access':case 'vps/preflight':case 'vps/trial-options':return t('SSH check failed. Verify the host key, login and root access.','Проверьте отпечаток SSH, данные для входа и права root.');
   case 'pro/key':return t('Key update unconfirmed. Check the public key, SSH policy and /root/.ssh/authorized_keys before retrying.',
    'Добавление ключа не подтверждено. До повтора проверьте публичный ключ, настройки SSH и /root/.ssh/authorized_keys.');
   case 'pro/zone':return t('Local registry unavailable. Set a zone manually.','Локальная база недоступна. Укажите зону вручную.');
   case 'vps/dependencies':return t('Check APT and dpkg before retrying.','Перед повтором проверьте APT и dpkg.');
   case 'vps/install':return t('Installation unconfirmed. Check the service, inbound rules for the displayed port and any pending cleanup before resuming.',
    'Установка не подтверждена. Перед продолжением проверьте службу, входящие правила для указанного порта и завершение отката.');
   case 'vps/probe':return t('TCP and UDP verification failed. Check the route and firewall.','Проверка TCP и UDP не пройдена. Проверьте маршрут и файрвол.');
   case 'vps/pool':case 'vps/connect':return t('Check Windows consent and the tunnel status in VPN before retrying.',
    'Перед повтором проверьте подтверждение Windows и состояние туннеля в VPN.');
   default:return t('Could not confirm the operation. Refresh the plan before retrying.','Результат не подтверждён. Перед повтором обновите план.');
  }
 }
 async function run(f,job){
  if(!current(f))return;
  try{await job()}
  catch(error){
   if(!current(f))return;
   clearLogin(f);
   panel(f,t('Stopped','Остановлено'),'finish',identity(f)+
    `<p class="error" role="alert">${esc(message(error,f.op))}</p>`,t('Back to plan','Вернуться к плану'));
  }
 }
 async function request(f,path,body,login=false){
  require(current(f));
  f.op=path;
  if(login){
   const h=host(f);
   require(f.login?.host===h&&h.fingerprint===f.pin&&body.server===h.server&&body.ssh_port===h.ssh_port&&body.fingerprint===f.pin);
   body[f.login.method]=f.login.value;
  }
  // api serializes synchronously. Do not retain copies in the request object.
  const response=api(path,body);
  if(body){delete body.password;delete body.private_key;delete body.public_key}
  const data=await response;
  require(current(f));
  return data;
 }
 async function idle(f,kind){
  const state=await request(f,'vps');
  require(state.busy===false&&!state.active_id&&['disconnected','failed'].includes(state.connection),
   t('Finish the current operation and disconnect in VPN first.','Сначала завершите операцию и отключите туннель в VPN.'));
  if(kind==='deploy'||kind==='lab')require(state.relay_available===true,t('This build has no Linux relay.','В этой сборке нет службы для Linux.'));
  if(kind==='lab'||kind==='deploy'||kind==='connect'){
   require(channelLab.statusOK(state)&&
    !state.installations.some(r=>r.change_pending)&&!state.trial_pending.some(r=>f.ctx.plan.hosts.some(h=>r.server===h.server)),
    t('Refresh status on the board and finish pending cleanup or recovery first.',
     'Обновите статус на доске и завершите очистку или восстановление.'));
  }
  if(kind==='connect')require(state.worker_available===true,t('Use a Windows build with tunnel support.','Нужна сборка Windows с поддержкой туннеля.'));
 }
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 // Check the route shown in the editor against every reviewed step before
 // requesting a login. The owner API independently validates each mutation.
 function checkSteps(plan,steps){
  const seen=new Map();
  for(const s of steps){
   const c=by(plan.channels,s.channel_id),h=by(plan.hosts,s.host_id);
   require(h&&h.fingerprint&&c?.host_id===h.id&&c.role===s.role&&Object.hasOwn(role(),c.role)&&!seen.has(c.id));
   require(channelLab.info(c.method)&&(c.role==='direct'||channelLab.info(c.method).cascade));
   require(s.depends_on===(c.exit_id??null));
   if(c.role==='entry'){
    const b=seen.get(c.exit_id);
    require(b?.role==='exit'&&b.host_id!==h.id&&b.source===h.server&&s.exit_id===b.installation_id);
    if(s.action!=='create')require(b.action==='keep'&&uuid(s.exit_id));
   }else require(s.exit_id===null&&!c.exit_id);
   if(c.role==='exit')require(plan.channels.filter(other=>other.role==='entry'&&other.exit_id===c.id).length===1);
   if(c.role!=='exit')require(s.source===null);
   if(s.action==='create')require(s.setup_id===null&&s.installation_id===null);
   else if(s.action==='resume')require(s.setup_id===null?uuid(s.installation_id):uuid(s.setup_id)&&s.installation_id===null);
   else require((s.action==='keep'||s.action==='verify'&&s.role!=='exit')&&uuid(s.installation_id)&&s.setup_id===null);
   seen.set(c.id,s);
  }
 }
 function connection(f,review){
  const {plan}=f.ctx;
  const g=by(plan.groups,plan.rules.find(r=>r.kind==='default')?.group_id);
  require(g&&g.channels.length>=1&&g.channels.length<=6&&['priority','quality','round_robin'].includes(g.mode));
  const ids=g.channels.map(key=>{
   const s=review.steps.find(s=>s.channel_id===key);
   require(s&&s.role!=='exit');
   return s.action==='keep'?s.installation_id:null;
  });
  if(ids.includes(null)){require(!review.connection);return null}
  const c=review.connection;
  require(ids.every(uuid)&&new Set(ids).size===ids.length&&c?.group_id===g.id&&c.mode===g.mode&&same(ids,c.ids));
  return g;
 }
 // Only the requested transition is allowed, including B's UUID becoming
 // available to its designated entry. Never adopt another tab's progress.
 async function review(f,transition,id){
  const {ctx}=f,{version,plan}=ctx;
  const next=await request(f,'pro/review',{version});
  require(ctx.reviewOK(next)&&next.version===version);
  if(f.kind==='deploy'||f.kind==='connect'){
   const expected=structuredClone(ctx.review.steps),s=expected[f.index];
   if(transition==='checkpoint'){
    require(s.action==='create'&&uuid(id));s.action='resume';s.setup_id=id;
   }else if(transition==='confirmed'){
    require(uuid(id)&&(!s.installation_id||s.installation_id===id));
    s.action='keep';s.installation_id=id;s.setup_id=null;
    if(s.role==='exit')for(const entry of expected)if(entry.depends_on===s.channel_id)entry.exit_id=id;
   }
   require(next.valid===true&&!next.issues.length&&next.steps.length===plan.channels.length&&same(expected,next.steps)&&
    same(ctx.review.extra,next.extra)&&same(ctx.review.preview,next.preview));
   checkSteps(plan,next.steps);
   connection(f,next);
  }else{
   const i=plan.hosts.findIndex(h=>h.id===ctx.host.id);
   require(i>=0&&!next.issues.some(issue=>issue.path.startsWith('hosts['+i+']')&&issue.code!=='fingerprint'));
  }
  ctx.publishReview(next);
 }
 async function zone(f){
  const {zone,source}=await request(f,'pro/zone',{server:host(f).server});
  require(source==='registry'&&/^[A-Z]{2}$/.test(zone),t('No local match. Set the zone manually.','Адреса нет в локальной базе. Укажите зону вручную.'));
  f.zone=zone;
  panel(f,t('Zone by IP','Зона по IP'),'zone',identity(f)+
   `<div class="split"><span>${displayName(host(f).zone||'—')}</span>${icon('arrow')}<b class="badge">${zone}</b></div>
    <p>${t('Registration country from the local database. Applying it replaces your current label.',
     'Страна регистрации IP из локальной базы. При сохранении заменит текущую зону.')}</p>`,t('Apply zone','Применить зону'));
 }
 async function discover(f){
  clearLogin(f);
  if(f.kind==='deploy'){
   const {plan}=f.ctx,s=step(f);
   const c=by(plan.channels,s.channel_id),h=by(plan.hosts,s.host_id);
   require(h&&c?.host_id===h.id&&c.role===s.role&&h.fingerprint);
   if(s.role==='entry'){
    const exit=f.ctx.review.steps.find(other=>other.channel_id===c.exit_id);
    require(exit?.role==='exit'&&exit.action==='keep'&&uuid(s.exit_id)&&exit.installation_id===s.exit_id);
   }
   f.host=h;f.channel=c;
  }
  const h=host(f);
  wait(f,t('Reading SSH fingerprint…','Получаем отпечаток SSH…'));
  const {fingerprint}=await request(f,'vps/discover',address(h));
  require(/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)&&(!h.fingerprint||fingerprint===h.fingerprint),
   t('Unexpected SSH fingerprint. Verify the host in your provider console. No login was sent.',
   'Отпечаток SSH не совпал. Проверьте VPS в консоли провайдера. Данные для входа не отправлены.'));
  f.pin=fingerprint;
  panel(f,t('Verify SSH fingerprint','Сверьте отпечаток SSH'),'pin',identity(f)+
   `<p>${t('Compare every character with the host fingerprint in the provider console. Stop if they differ.',
    'Сравните каждый символ с отпечатком сервера в консоли провайдера. При несовпадении остановитесь.')}</p>
   <div class="vpn"><code class="item pin">${esc(fingerprint)}</code></div>
   <small>${t('Only public settings are saved on this PC. Login details come next.',
    'На этом ПК сохраняются только публичные настройки. Данные для входа понадобятся на следующем шаге.')}</small>`,
   t('Fingerprints match','Отпечатки совпадают'));
 }
 const route=s=>s.role==='entry'?{exit_id:s.exit_id}:s.role==='exit'?{source:s.source}:{};
 async function confirmPin(f){
  const {ctx}=f,h=host(f);
  require(f.pin&&(!h.fingerprint||h.fingerprint===f.pin));
  if(!h.fingerprint)require(await ctx.updateHost({fingerprint:f.pin}));
  require(current(f)&&host(f).fingerprint===f.pin);
  await review(f);
  if(f.kind==='deploy'&&step(f).action==='create'){
   const {port,method,role}=f.channel;
   const data=await request(f,'vps/save-plan',{...target(h),pro:guard(f),channels:[{port,method}],
    setup:{device:false,batch:false,role,...route(step(f))}});
   await review(f,'checkpoint',data.id);
  }
  login(f,'password');
 }
 const trialAction=all=>all?t('Test all','Проверить все'):t('Test selected','Проверить выбранные');
 function login(f,method){
  f.method=method;
  f.catalog=channelLab.version;
  const choice=(value,text)=>btn('pd-method',text,'','',value,'aria-pressed="'+(method===value)+'"');
  const lab=f.ctx.lab,tests=f.lab?f.lab.tests():lab?.mode==='auto'?channelLab.seed(lab.port):null;
  panel(f,t('Root access','Доступ root'),'login',identity(f)+
   `<div class="vpn"><div class="switch">${choice('password',t('Password','Пароль'))}${choice('private_key',t('Private key','Приватный ключ'))}</div></div>
    ${method==='password'?`<label>${t('Root password','Пароль root')}<input type="password" name="password" required autocomplete="off" maxlength="4096"></label>`:
     `<label>${t('Unencrypted private key for root','Приватный ключ root без пароля')}<textarea name="private_key" required rows="4" autocomplete="off" spellcheck="false" maxlength="65536"></textarea></label>`}
    ${lab?`<p>${tests?trialNote():t('Inspect free ports before choosing which channels to test.','Проверим свободные порты перед выбором вариантов для испытаний.')}</p>`:''}
    <small>${lab?t('The login is cleared after the comparison or on exit.','Данные для входа удаляются после сравнения или при выходе.'):
     t('Read-only check. Login details stay in memory for this step and are cleared on exit.',
     'Проверка без изменений. Данные для входа остаются в памяти на время этого шага и очищаются при выходе.')}</small>`,
    lab?tests?trialAction(f.all):t('Check ports','Проверить порты'):
     f.kind==='deploy'?t('Check server','Проверить сервер'):t('Check access','Проверить доступ'),
    tests?channelLab.preview(tests)+btn('close',t('Cancel','Отмена'),'','ghost'):'');
 }
 function takeSecret(v,key){
  const value=v.get(key);
  v.delete(key);
  modal.querySelector('[name="'+key+'"]').value='';
  require(typeof value==='string'&&value.length>0,t('Enter a login.','Введите данные для входа.'));
  return value;
 }
 const loginTarget=f=>({...target(host(f)),version:f.ctx.version,host_id:host(f).id});
 async function checkAccess(f,v){
  f.login={host:host(f),method:f.method,value:takeSecret(v,f.method)};
  if(f.kind==='lab'){
   // Port and UFW reports belong to this login and one outer transport.
   f.ports=new Map();
   return prepareTrials(f);
  }
  if(f.kind==='deploy')return inspect(f);
  wait(f,t('Checking root access…','Проверяем доступ root…'));
  await review(f);
  const result=await request(f,'pro/access',loginTarget(f),true);
  require(result.ok===true);
  if(f.kind==='access'){
   clearLogin(f);
   panel(f,t('SSH access verified','Доступ по SSH подтверждён'),'finish',identity(f)+
    `<b class="row accent">${icon('check')}root · UID 0</b>`,t('Done','Готово'));
   return;
  }
  panel(f,t('Add a public SSH key','Добавить публичный SSH-ключ'),'key',identity(f)+
   `<label>${t('One public key without options','Один публичный ключ без опций')} · ssh-ed25519
    <textarea name="public_key" rows="3" autocomplete="off" spellcheck="false" required></textarea></label>
    <p>${t('Anyone holding its private key may gain root access. Existing keys will be kept.',
     'Владелец парного приватного ключа может получить доступ root. Существующие ключи сохранятся.')}</p>
    <label class="row"><input type="checkbox" name="approve" required><span class="grow">
     ${t('Allow this key for root on','Разрешить этот ключ для root на')} ${esc(host(f).server)}</span></label>`,
    t('Add key','Добавить ключ'));
 }
 const trialNote=()=>t('Each trial starts a temporary service. The next one waits for confirmed cleanup.',
  'Каждый вариант запускает временную службу. Следующий стартует после подтверждённой очистки.');
 const trialTarget=f=>({...target(host(f)),pro:{version:f.ctx.version,host_id:host(f).id}});
 const portReport=(f,c)=>f.ports?.get(channelLab.info(c.method)?.transport)?.get(+c.port);
 const available=p=>p?.state==='free'&&p.firewall!=='restricted';
 function portHint(f,c){
  const socket=channelLab.socket(c.method),p=portReport(f,c);
  if(f.ctx.lab.reserved.includes(+c.port))return `<b class="error">${socket} · ${t('Reserved','Зарезервирован')}</b>`;
  if(!p)return socket+' · '+t('Port and UFW unchecked','Порт и UFW не проверены');
  const state=p.state==='free'?channelLab.free(c.method):vpnPage.portStates()[p.state];
  return `<span class="${available(p)?'':'error'}">${state} · UFW ${socket} · ${vpnPage.firewalls()[p.firewall]}</span>`;
 }
 function selectedChannels(f){
  const chosen=f.lab.selected(!f.tested);
  if(f.tested&&chosen.some(c=>!available(portReport(f,c))))
   throw Error(t('Check the chosen ports and UFW rules.','Проверьте выбранные порты и правила UFW.'));
  return chosen;
 }
 function validateLab(f){
  if(!current(f)||f.form!=='pd-lab')return;
  const test=modal.querySelector('[data-action=pd-trial]'),all=f.lab.all();
  test.disabled=!f.ctx.canTest();
  test.dataset.value=all?'all':'';
  test.lastChild.textContent=trialAction(all);
  const submit=modal.querySelector('button.primary'),hint=$('#pd-selection');
  if(!submit)return;
  try{
   const chosen=selectedChannels(f);
   hint.textContent=t('Pool order','Порядок в пуле')+' · '+chosen.map(c=>c.port).join(' → ');
   submit.disabled=false;
  }catch(error){
   hint.textContent=error.message;
   submit.disabled=true;
  }
 }
 function table(f,interrupted=false,occupied=''){
  const {lab}=f.ctx,choose=!f.tested&&(lab.mode!=='manual'||!!f.ports),save=!interrupted&&!choose;
  const test=btn('pd-trial',trialAction(f.lab.all()),'pulse',choose?'p-strong':'');
  const heading=interrupted||occupied?t('Trials interrupted','Испытания прерваны'):f.tested?t('Trial results','Результаты испытаний'):t('Direct channels','Прямые каналы');
  panel(f,heading,interrupted?'finish':'lab',`
   <b>${displayName(lab.title)} · ${esc(host(f).server)}</b>
   ${occupied?`<p class="error" role="alert">${esc(occupied)}</p>`:
    interrupted?`<p class="error" role="alert">${t('No result applied. Refresh status on the board. Retry cleanup if it is still pending.',
     'Результаты не применены. Обновите статус на доске. Если очистка не подтверждена, повторите её.')}</p>`:
     choose?`<p>${trialNote()} ${t('Local port checks cannot verify provider firewall rules.','Локальная проверка портов не учитывает файрвол провайдера.')}</p>`:
     !f.tested?`<small>${t('Manual settings have no measurements.','Для ручных настроек нет замеров.')}</small>`:''}
   ${!interrupted&&f.blocked?`<p class="error" role="alert">${t('Some ports or UFW rules prevent testing. Change the marked ports or leave those rows unchecked. No trial started.',
    'Некоторые порты заняты или закрыты в UFW. Измените отмеченные порты или снимите флажки в этих строках. Пробы не запускались.')}</p>`:''}
   ${f.lab.html()}
   ${save?`<div class="p-field-pair">${lab.poolOptions}<div class="stack tight">
    <b id="pd-selection" aria-live="polite"></b><small>${t('A new pool uses priority. Existing pools keep their mode and other members.',
     'Новый пул работает по приоритету. В существующем сохранятся режим и остальные каналы.')}</small></div></div>`:''}`,
   interrupted?t('Back to plan','Вернуться к плану'):save?f.tested?t('Save to draft','Сохранить в план'):
    t('Save without trials','Сохранить без испытаний'):'',interrupted?'':f.lab.preview()+test);
  if(interrupted){
   modal.querySelector('[data-lab-table]').inert=true;
   return;
  }
  if(save&&f.pool!==undefined)modal.querySelector('[name=pool]').value=f.pool;
  f.lab.bind(modal);
  validateLab(f);
 }
 function makeTable(f,channels,suggested=[]){
  f.lab=channelLab.create({channels,suggested,maxSelected:6,portHint:c=>portHint(f,c),onEdit:()=>validateLab(f)});
 }
 function manual(f){
  const {port,method,reserved}=f.ctx.lab;
  let backup=port;
  do{backup=backup===65535?1024:backup+1}while(reserved.includes(backup));
  makeTable(f,[{port,method},{port:backup,method}]);
  table(f);
 }
 async function inspectPort(f,c){
  const transport=channelLab.info(c.method)?.transport;
  require(transport);
  const cached=portReport(f,c);
  if(cached&&(!f.lab||available(cached)))return;
  const r=await request(f,'vps/trial-options',{...trialTarget(f),...c},true);
  vpnPage.validateReport(r,[c],5);
  require(['debian','ubuntu'].includes(r.os)&&r.x86_64&&r.root&&r.systemd&&r.paths&&r.space&&!r.busy&&!r.missing.length,
   t('The server is not ready for trials. Check systemd, free space and required utilities.',
    'Сервер не готов к испытаниям. Проверьте systemd, свободное место и необходимые утилиты.'));
  const ports=f.ports.get(transport)||new Map();
  for(const p of [...r.ports,...r.suggested])if(!f.ctx.lab.reserved.includes(p.port))ports.set(p.port,p);
  f.ports.set(transport,ports);
 }
 async function prepareTrials(f){
  wait(f,t('Checking available ports…','Проверяем свободные порты…'));
  await idle(f,'lab');
  require(f.catalog===channelLab.version,t('Methods or upload size changed. Reopen the comparison.',
   'Изменились методы или объём отправки. Откройте сравнение заново.'));
  await review(f);
  const {port,method,mode}=f.ctx.lab;
  if(!f.lab){
   const variants=mode==='auto'?channelLab.auto:[method,...channelLab.auto.filter(m=>m!==method)];
   for(const method of variants)await inspectPort(f,{port,method});
   // A free TCP listener says nothing about UDP or the corresponding UFW rule.
   const used=new Set(),suggested=new Set();
   const channels=variants.map(method=>{
    const ports=[...f.ports.get(channelLab.info(method).transport).values()].filter(available);
    for(const p of ports)suggested.add(p.port);
    const pick=ports.find(p=>!used.has(p.port))||ports[0];
    if(pick)used.add(pick.port);
    return {port:pick?.port??port,method,test:!!pick};
   });
   makeTable(f,channels,[...suggested]);
   f.blocked=channels.some(c=>!c.test);
   if(mode==='trial'||f.blocked)return table(f);
  }else{
   const tests=f.lab.tests();
   f.lab.invalidate();
   for(const c of tests)await inspectPort(f,c);
   f.blocked=tests.some(c=>!available(portReport(f,c)));
   if(f.blocked){
    f.tested=false;
    clearLogin(f);
    return table(f);
   }
  }
  return compare(f);
 }
 async function saveChannels(f,pool){
  require(!f.login&&(f.tested||f.ctx.lab.mode==='manual'&&!f.ports));
  if(f.tested){
   // Another tab can start work while the owner adjusts the pool order.
   const clean=await f.ctx.refreshStatus();
   if(!current(f))return;
   if(!clean)return table(f,true);
  }
  return f.ctx.lab.save(selectedChannels(f),pool);
 }
 async function compare(f){
  f.tested=true;
  let complete=false,occupied;
  try{
   await f.lab.run({
    all:f.all===true,
    current:()=>current(f),
    progress:(i,n)=>wait(f,t('Testing and cleaning up','Проверка и очистка')+' · '+(i+1)+' / '+n),
    send:(channels,index)=>{
     // Esc/close invalidates this flow. The dispatched attempt finishes remotely.
     // The board stays blocked until a fresh owner status confirms no pending row.
     f.ctx.markUncertain();
     return request(f,'vps/trial',{...trialTarget(f),channels,index},true);
    }
   });
   complete=true;
  }catch(error){
   if(error instanceof channelLab.PortBusy)occupied=error.message;
  }finally{clearLogin(f)}
  if(!current(f))return;
  const clean=await f.ctx.refreshStatus();
  if(!current(f))return;
  if(clean&&occupied){
   // Keep the choices editable, but discard stale availability and partial scores.
   f.ports.clear();
   f.lab.invalidate();
   f.blocked=f.tested=false;
   return table(f,false,occupied);
  }
  table(f,!complete||!clean);
 }
 function runChecked(f,all){
  const tests=f.lab.tests();
  require(all===f.lab.all());
  f.all=all;
  if(tests.some(r=>f.ctx.lab.reserved.includes(r.port)))
   throw Error(t('Port reserved by SSH or another channel.','Порт занят SSH или другим каналом.'));
  f.pool=modal.querySelector('[name=pool]')?.value??f.pool;
  if(f.login)return void run(f,()=>prepareTrials(f));
  return run(f,async()=>{
   await idle(f,'lab');
   await review(f);
   await discover(f);
  });
 }
 async function installKey(f,v){
  require(f.kind==='key'&&v.has('approve'));
  const line=takeSecret(v,'public_key').replace(/\r?\n$/,'');
  // Do not normalize multiline input into a single key. Discard its comment.
  const key=/^ *ssh-ed25519 +(AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43})(?: +[A-Za-z0-9._+@-]{1,128})? *$/.exec(line);
  require(key&&key[0]===line&&line.length<=256,t('Use a single ssh-ed25519 public key without options. Start again with a fresh login.',
   'Нужна одна строка публичного ключа ssh-ed25519 без опций. Повторите вход.'));
  wait(f,t('Adding your key…','Добавляем ключ…'));
  await review(f);
  const result=await request(f,'pro/key',{...loginTarget(f),public_key:'ssh-ed25519 '+key[1]},true);
  clearLogin(f);
  if(result.ok!==true||!['added','unchanged'].includes(result.status))throw Error();
  panel(f,result.status==='added'?t('Public key added','Публичный ключ добавлен'):t('Key already present','Ключ уже установлен'),'finish',
   identity(f)+`<p>${t('Check SSH again with the matching private key before relying on this login.',
    'Отдельно проверьте вход по SSH с парным приватным ключом, прежде чем полагаться на него.')}</p>`,t('Done','Готово'));
 }
 async function inspect(f,afterPackages=false){
  wait(f,t('Checking the server without changes…','Проверяем сервер без изменений…'));
  await review(f);
  const s=step(f),{port,method}=f.channel;
  const engine=!channelLab.isSS(method);
  const r=await request(f,'vps/preflight',{...target(host(f)),pro:guard(f),ports:[port],...(engine?{engine_channels:[{port,method}]}:{}),
   ...(s.role==='exit'?{source:s.source}:{})},true);
  vpnPage.validateReport(r,[f.channel]);
  const p=r.ports[0],install=s.action==='resume';
  require(['ubuntu','debian'].includes(r.os)&&r.x86_64&&r.root&&r.systemd,
   t('Use Debian 12+ or Ubuntu 24.04+ x86-64 with systemd and root SSH.','Нужен Debian 12+ или Ubuntu 24.04+ x86-64 с systemd и SSH для root.'));
  require(!r.busy,t('Wait for the other installation to finish.','Дождитесь завершения другой установки.'));
  if(r.missing.length){
   require(install&&r.apt&&r.packages.length&&!afterPackages,
    t('Restore missing utilities manually and check again.','Восстановите недостающие утилиты вручную и повторите проверку.')+' '+r.missing.join(', '));
   f.report=r;
   panel(f,t('Missing packages','Недостающие пакеты'),'packages',identity(f)+
    `<b class="item">${esc(r.packages.join(', '))}</b>
     <p>${t('APT may add dependencies. There is no automatic rollback. Waymesh will check the server again.',
     'APT может добавить зависимости. Автоматического отката нет. Затем Waymesh повторно проверит сервер.')}</p>
     <label class="row"><input type="checkbox" name="refresh_indexes" ${r.indexes?'':'required'}><span class="grow">
      ${t('Refresh APT indexes','Обновить индексы APT')} ${r.indexes?'':t('(required)','(обязательно)')}</span></label>
     <label class="row"><input type="checkbox" name="approve" required><span class="grow">
      ${t('Install these packages on','Установить указанные пакеты на')} ${esc(host(f).server)}</span></label>`,
    t('Install packages','Установить пакеты'));
   return;
  }
  require(r.paths&&r.space,t('Check installation paths and free space under /opt.','Проверьте пути установки и свободное место в /opt.'));
  const suitable=install?p.state==='free'||s.installation_id&&['owned','incomplete'].includes(p.state):p.state==='owned';
  const state=p.state==='free'?channelLab.free(method):vpnPage.portStates()[p.state];
  require(suitable&&p.firewall!=='restricted',
   state+' · UFW '+vpnPage.firewalls()[p.firewall]+'. '+
   t('Inspect the service and inbound rules for ','Проверьте службу и входящие правила для ')+channelLab.socket(method)+'.');
  if(!install){
   clearLogin(f);
   if(s.role==='exit'){
    require(s.action==='keep');
    await review(f);
    return advance(f);
   }
  }
  const exit=s.role==='exit';
  panel(f,install?t('Ready to install','Можно устанавливать'):t('Existing service','Служба уже установлена'),install?'install':'probe',
   identity(f)+`<div class="vpn"><div class="facts">
    <span class="row">${icon('check',16)}${r.os==='debian'?'Debian':'Ubuntu'} · x86-64</span>
    <span class="row">${icon('check',16)}root · systemd</span>
    <span class="row">${icon('check',16)}${state}</span>
    <span class="row">UFW · ${channelLab.socket(method)} · ${vpnPage.firewalls()[p.firewall]}</span></div></div>
    <p>${exit?t('Waymesh will test this exit through entry A. Allow TCP and UDP from',
     'Waymesh проверит этот выход через вход A. Разрешите TCP и UDP с адреса')+' <b>'+esc(s.source)+'</b>.':
     install?t('Install this service and test TCP and UDP. If the check fails, Waymesh attempts to remove the newly created service.',
     'Установим службу и проверим TCP и UDP. При сбое проверки Waymesh попытается удалить созданную службу.'):
     t('Test TCP and UDP without reinstalling the service.','Проверим TCP и UDP без переустановки службы.')}</p>
    ${engine?`<small>${channelLab.details(method)}</small>`:''}
    <small>${t('Local checks only. Check inbound rules at the provider. Windows stays disconnected.',
     'Проверка локальная. Сверьте входящие правила у провайдера. Windows останется без VPN.')}</small>`,
   install?exit?t('Install exit B','Установить выход B'):t('Install and verify','Установить и проверить'):
    t('Verify ','Проверить ')+channelLab.transport(f.channel.method));
 }
 async function packages(f,v){
  const r=f.report;
  require(v.has('approve')&&r?.packages.length&&(r.indexes||v.has('refresh_indexes')));
  wait(f,t('Installing approved packages…','Устанавливаем выбранные пакеты…'));
  await review(f);
  const s=step(f);
  require(s.action==='resume'&&uuid(s.setup_id||s.installation_id));
  const result=await request(f,'vps/dependencies',{...target(host(f)),pro:guard(f),plan_id:s.setup_id||s.installation_id,
   packages:r.packages,refresh_indexes:v.has('refresh_indexes')},true);
  if(result.ok!==true)throw Error();
  f.report=null;
  return inspect(f,true);
 }
 async function install(f){
  wait(f,t('Installing and verifying the service…','Устанавливаем и проверяем службу…'));
  await review(f);
  const s=step(f),{port,method,role}=f.channel;
  require(s.action==='resume'&&uuid(s.installation_id||s.setup_id)&&!(s.installation_id&&s.setup_id));
  const result=await request(f,'vps/install',{...target(host(f)),pro:guard(f),port,method,role,device:false,...route(s),
   ...(s.setup_id?{setup_id:s.setup_id}:{resume_id:s.installation_id})},true);
  clearLogin(f);
  if(!uuid(result.id))throw Error();
  await review(f,'confirmed',result.id);
  return advance(f);
 }
 async function probe(f){
  wait(f,t('Verifying ','Проверяем ')+channelLab.transport(f.channel.method)+'…');
  await review(f);
  const s=step(f),id=s.installation_id;
  require(uuid(id)&&s.role!=='exit'&&['keep','verify'].includes(s.action));
  const result=await request(f,'vps/probe',{id,pro:guard(f)});
  if(result.ok!==true)throw Error();
  await review(f,'confirmed',id);
  return advance(f);
 }
 async function advance(f){
  f.index++;
  const {steps}=f.ctx.review;
  if(f.index<steps.length)return discover(f);
  require(steps.every(s=>s.action==='keep')&&connection(f,f.ctx.review));
  panel(f,t('Plan verified','План проверен'),'complete',
   `<b class="row accent">${icon('check')}${t('Verified channels','Каналы проверены')} · ${steps.length}</b>
    <p>${t('Both transports checked through each direct channel or entry. Windows is still disconnected.',
     'Оба транспорта проверены через каждый прямой канал или вход. Windows пока не подключена.')}</p>`,
   t('Connect Windows','Подключить Windows'),btn('pd-finish',t('Done','Готово'),'','ghost'));
 }
 function connectDialog(f){
  const g=connection(f,f.ctx.review);
  require(g);
  const modes={priority:t('Priority','Приоритет'),quality:t('Quality','Качество'),round_robin:t('Rotation','Ротация')};
  panel(f,t('Connect Windows','Подключить Windows'),'connect',
   `<div class="split"><b>${displayName(g.name)}</b><span class="badge">${g.channels.length>1?modes[g.mode]:t('Single channel','Один канал')}</span></div>
    <div class="stack tight item">${g.channels.map((id,i)=>{
     const c=by(f.ctx.plan.channels,id),h=by(f.ctx.plan.hosts,c.host_id);
     return `<div class="split"><b>${i+1}. ${displayName(c.name)}</b><small>${esc(h.server)}:${esc(c.port)}</small></div>`;
    }).join('')}</div>
    <p>${t('Windows will ask for administrator consent (UAC) to start the tunnel. Check live status and disconnect in VPN.',
     'Windows запросит права администратора (UAC) для запуска туннеля. Состояние и отключение доступны во вкладке VPN.')}</p>
    ${f.ctx.review.preview.length?`<small>${t('Domain rules remain previews only.','Правила доменов останутся только на схеме.')}</small>`:''}`,
   t('Connect','Подключить'));
 }
 async function connect(f){
  f.kind='connect';
  wait(f,t('Check the Windows UAC prompt…','Подтвердите запрос UAC в Windows…'));
  await idle(f,'connect');
  await review(f);
  const {group_id,ids,mode}=f.ctx.review.connection;
  const pro={version:f.ctx.version,group_id};
  const result=ids.length===1?await request(f,'vps/connect',{id:ids[0],pro}):await request(f,'vps/pool',{ids,mode,pro});
  if(result.ok!==true)throw Error();
  // Only the worker page reports connection status and holds the disconnect handle.
  require(current(f));closeModal();act('vpn');
 }
 function open(kind,ctx){
  reset();
  const f=flow={kind,ctx,index:0};
  return run(f,async()=>{
   if(kind==='lab'&&ctx.lab.mode==='manual')return manual(f);
   if(kind==='zone')return zone(f);
   if(kind==='connect')return connectDialog(f);
   await idle(f,kind);
   await review(f);
   return discover(f);
  });
 }
 function action(a,value){
  const f=flow;
  if(!current(f))return;
  if(a==='pd-trial'&&f.form==='pd-lab')return runChecked(f,value==='all');
  if(a==='pd-finish'&&f.form==='pd-complete')return f.ctx.finish();
  if(a==='pd-method'&&f.form==='pd-login'&&['password','private_key'].includes(value)&&value!==f.method){
   modal.querySelector('[name="'+f.method+'"]').value='';
   login(f,value);
  }
 }
 function submit(kind,v){
  const f=flow;
  if(!current(f)||kind!==f.form)return;
  if(kind==='pd-lab')return saveChannels(f,v.get('pool'));
  // Long trial series keep their own ticket, so Escape remains available.
  if(kind==='pd-login'&&f.kind==='lab')return void run(f,()=>checkAccess(f,v));
  return run(f,async()=>{
   switch(kind){
    case 'pd-zone':
     require(await f.ctx.updateHost({zone:f.zone,zone_source:'registry'}));
     return f.ctx.finish();
    case 'pd-pin':return confirmPin(f);
    case 'pd-login':return checkAccess(f,v);
    case 'pd-key':return installKey(f,v);
    case 'pd-packages':return packages(f,v);
    case 'pd-install':return install(f);
    case 'pd-probe':return probe(f);
    case 'pd-complete':return connectDialog(f);
    case 'pd-connect':return connect(f);
    case 'pd-finish':return f.ctx.finish();
   }
  });
 }
 return {open,action,submit,reset};
})();

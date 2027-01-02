// Shared by the direct wizard and the Pro board. A measured row belongs to
// exactly one port and method. Trial UUIDs never become installation IDs.
const channelLab=(()=>{
 // The first-generation profile has no method field. Its identity is fixed
 // even if the owner catalog changes order.
 const defaultCipher='2022-blake3-aes-256-gcm';
 let catalog=new Map(),methods=[],ss=[],auto=[],relayBytes=0,catalogVersion=0;
 const info=method=>catalog.get(method);
 const isSS=method=>info(method)?.protocol==='shadowsocks';
 const label=method=>{
  const c=info(method);
  return c?c.label+(c.experimental?t(' (experimental)',' (экспериментальный)'):''):'—';
 };
 const protocol=method=>isSS(method)?'Shadowsocks 2022':label(method);
 const datagram=method=>info(method)?.datagrams==='XUDP'?'XUDP':'UDP';
 const transport=method=>'TCP + '+datagram(method);
 const socket=method=>({'tcp+udp':'TCP + UDP',tcp:'TCP',udp:'UDP'})[info(method)?.transport]||'—';
 const free=method=>socket(method)==='TCP + UDP'?t('Both free','Оба свободны'):
  socket(method)+t(' free',' свободен');
 const details=method=>{
  const c=info(method);
  return c?esc([t('Port','Порт')+' '+socket(method),c.security,c.authentication,c.datagrams].join(' · ')):'—';
 };
 const seed=(port,desktop=true)=>(desktop?auto:ss).map(method=>({port,method}));
 function preview(channels){
  if(!relayBytes)return `<div class="lab-preview">${t('No relay in this build. Trials are unavailable.',
   'В этой сборке нет реле. Испытания недоступны.')}</div>`;
  const count=channels.length,total=count*relayBytes;
  const format=bytes=>bytes<1024**2?bytes+' '+t('bytes','байт'):
   +(bytes/1024**2).toFixed(2)+' '+t('MiB','МиБ');
  return `<div class="lab-preview stack tight" aria-live="polite">
   <b>${t('Upload to VPS','Отправка на VPS')} · ${format(total)}</b>
   <span>${channels.map(c=>esc(label(c.method))).join(' · ')||'—'}</span>
   <small>${count} × ${format(relayBytes)} · ${t('Relay copies only. SSH overhead and installation are extra.',
    'Только копии реле. Трафик SSH и установка не включены.')}</small>
  </div>`;
 }
 const options=(values,current,title)=>values.map(v=>
  `<option value="${esc(v)}" ${v===current?'selected':''}>${esc(title(v))}</option>`).join('');
 const cipherOptions=method=>options(ss,method,label);
 const protocols=method=>(info(method)?'':`<option selected disabled>${t('Unavailable','Недоступно')}</option>`)+
  options([defaultCipher,...methods.filter(m=>!isSS(m))],isSS(method)?defaultCipher:method,protocol);
 const portOK=n=>Number.isInteger(n)&&n>=1024&&n<=65535;
 const randomId=id=>typeof id==='string'&&id.length===36&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id);
 // Commit the catalog only with a complete status, including cleanup data.
 function statusOK(s){
  if(typeof s?.busy!=='boolean'||!Array.isArray(s.methods)||!Number.isSafeInteger(s.relay_bytes)||
   s.relay_bytes<0||s.relay_available!==(s.relay_bytes>0)||!Number.isSafeInteger(s.methods.length*s.relay_bytes))return false;
  const entries=new Map();
  for(const c of s.methods){
   if(!['method','label','protocol','transport','security','authentication','datagrams']
    .every(k=>typeof c?.[k]==='string'&&c[k].trim())||
    !['device','cascade','custom_uuid','experimental','auto'].every(k=>typeof c[k]==='boolean')||
    c.supports_datagrams!==true||!['tcp','udp','tcp+udp'].includes(c.transport)||entries.has(c.method)||
    c.custom_uuid&&!['vless-tls','vmess','tuic'].includes(c.method)||
    c.device!==(c.protocol==='shadowsocks')||c.cascade!==c.device)return false;
   entries.set(c.method,c);
  }
  const selected=s.methods.filter(c=>c.auto).map(c=>c.method);
  if(!entries.get(defaultCipher)?.device||!selected.length||selected.length===entries.size||
   !Array.isArray(s.trial_pending)||!s.trial_pending.every(r=>
    randomId(r?.id)&&r.server&&portOK(r.port)&&Number.isInteger(r.ssh_port)&&r.fingerprint)||
   !Array.isArray(s.installations)||!s.installations.every(r=>r?.change_pending===null||
    randomId(r?.change_pending?.change_id)&&portOK(r.change_pending.new_port)&&entries.has(r.change_pending.method)&&
    Number.isInteger(r.generation)&&r.generation>0&&typeof r.change_pending.rotate_key==='boolean'))return false;
  if(relayBytes!==s.relay_bytes||JSON.stringify([...catalog.values()])!==JSON.stringify(s.methods))catalogVersion++;
  catalog=entries;
  methods=[...entries.keys()];
  ss=[defaultCipher,...methods.filter(m=>m!==defaultCipher&&isSS(m))];
  auto=selected;
  relayBytes=s.relay_bytes;
  return true;
 }
 const cleanError=()=>t('Trial interrupted. Check status and confirm cleanup before retrying.',
  'Проба прервана. Перед повтором проверьте состояние и убедитесь, что очистка завершена.');
 // Only a fresh owner status can rule out pending cleanup after a failed trial.
 class PortBusy extends Error{
  constructor({port,method}){
   const tcp=info(method).transport!=='udp';
   super(t(`Comparison stopped. Port ${port} is in use. Another service may be using it. `,
    `Сравнение остановлено. Порт ${port} занят. Возможно, его использует другая служба. `)+
    (tcp?t('After a TCP connection closes, the port can stay busy for about a minute. ',
     'После закрытия TCP-соединения порт может оставаться занятым около минуты. '):'')+
    t('Check the port again or choose another.','Проверьте порт ещё раз или выберите другой.'));
  }
 }
 const measured=r=>r?.median_ms!=null&&r.tcp_ms!=null&&r.udp_ms!=null;
 function accept(reply,c,seen){
  const row=reply?.results?.[0];
  const time=n=>n===null||Number.isSafeInteger(n)&&n>=0;
  if(reply?.cleanup_confirmed!==true||!Array.isArray(reply.results)||reply.results.length!==1||
    row?.cleanup_confirmed!==true||!randomId(row.id)||seen.has(row.id)||row.port!==c.port||row.method!==c.method||
    ![row.median_ms,row.tcp_ms,row.udp_ms].every(time)||row.median_ms!=null&&!measured(row))
   throw Error(cleanError());
  seen.add(row.id);
  return {median_ms:row.median_ms,tcp_ms:row.tcp_ms,udp_ms:row.udp_ms};
 }
 const pair=({port,method})=>({port:+port,method});
 const rank=(a,b)=>a.result.median_ms-b.result.median_ms||a.result.tcp_ms-b.result.tcp_ms||
  a.result.udp_ms-b.result.udp_ms;

 function create({channels,desktop=true,limit=desktop?methods.length:ss.length,maxSelected=limit,
  uniqueMethod=false,suggested=[],portHint,onEdit=()=>{}}){
  const version=catalogVersion;
  const allowed=desktop?methods:ss;
  const ports=[...new Set(suggested.map(p=>p.port??p).filter(portOK))];
  const rows=channels.map((c,i)=>({...pair(c),test:c.test!==false,
   use:c.test===false?'':!i?'primary':desktop&&i<maxSelected&&!channels.slice(0,i).some(other=>other.port===c.port)?'backup':''}));
  let attempted=false,running=false,revision=0,cleaned=0,noResults=false;
  const testing=()=>rows.filter(r=>r.test);
  const all=()=>desktop&&testing().length===allowed.length;
  function preset(ids){
   // Presets have one slot per method. Prefer an explicitly chosen port.
   const next=ids.map(method=>{
    const matches=rows.filter(r=>r.method===method);
    const row=matches.find(r=>r.use==='primary')||matches.find(r=>r.use==='backup')||matches.find(r=>r.test)||matches[0];
    return row?{...row,test:true}:{port:rows[0].port,method,test:true,use:''};
   });
   rows.splice(0,rows.length,...next);
   noResults=false;
  }
  function validate(list,trial){
   if(version!==catalogVersion)throw Error(t('Methods changed. Reopen the comparison.','Методы изменились. Откройте сравнение заново.'));
   const keys=new Set();
   if(!list.length||list.length>limit||list.some(c=>!portOK(+c.port)||!info(c.method)||!allowed.includes(c.method)))
    throw Error(t('Choose a channel and a port from 1024 to 65535.','Выберите канал и порт от 1024 до 65535.'));
   for(const c of list){
    const key=trial?(uniqueMethod?c.method:+c.port+'-'+c.method):+c.port;
    if(keys.has(key))throw Error(!trial?t('Use a different port for each permanent channel.','Для установки нужны разные порты.'):
     uniqueMethod?t('Test each method once in this wizard. Use Pro to test the same method on different ports.',
      'В мастере каждый метод проверяется один раз. Чтобы сравнить его на разных портах, откройте «Профи».'):
      t('Choose distinct port and method pairs.','Выберите разные сочетания порта и метода.'));
    keys.add(key);
   }
   return list.map(pair);
  }
  function tests(){return validate(testing(),true)}
  function invalidate(){
   cleaned=0;
   noResults=false;
   for(const row of rows)row.result=null;
  }
  function selected(manual=false){
   if(running)throw Error(cleanError());
   const first=rows.find(r=>r.use==='primary');
   if(!first)throw Error(t('Select a primary channel.','Выберите основной канал.'));
   const backups=rows.filter(r=>r.use==='backup');
   if(backups.length>=maxSelected)
    throw Error(t('Maximum permanent channels','Максимум постоянных каналов')+' · '+maxSelected);
   const chosen=[first,...backups.sort((a,b)=>measured(a.result)&&measured(b.result)?rank(a,b):0)];
   if(!manual&&chosen.some(r=>!r.test||!measured(r.result)))
    throw Error(t('Test the selected channels first.','Сначала проверьте выбранные каналы.'));
   return validate(chosen,false);
  }
  async function run({send,current=()=>true,progress=()=>{},all:explicitAll=false}){
   if(running||all()!==explicitAll||!relayBytes)throw Error(cleanError());
   const channels=tests(),list=testing(),seen=new Set(),start=revision;
   const check=()=>{if(start!==revision||version!==catalogVersion||!current())throw Error(cleanError())};
   check();
   attempted=running=true;
   // Preserve explicit choices across a rerun of the same measured pairs.
   // A previous score can never qualify a row in a new comparison.
   invalidate();
   for(const row of rows)row.use='';
   try{
    for(const [index,c] of channels.entries()){
     progress(index,channels.length);
     check();
     let reply;
     try{reply=await send(channels,index)}
     catch(error){
      check();
      if(error.status===502&&error.message==='The required relay port is already in use. Review the saved installation.'){
       ports.length=0; // The suggestions came from the same stale inventory.
       throw new PortBusy(c);
      }
      throw error;
     }
     check();
     list[index].result=accept(reply,c,seen);
     cleaned++;
    }
    const ranked=list.filter(r=>measured(r.result)).sort(rank);
    const backups=ranked.filter(r=>r.chosen==='backup');
    const primary=ranked.find(r=>r.chosen==='primary')||
     ranked.find(r=>r.chosen===undefined&&!backups.some(b=>+b.port===+r.port));
    if(primary)primary.use='primary';
    const used=new Set(primary?[+primary.port]:[]);
    for(const row of [...backups,...ranked]){
     if(!desktop||used.size>=maxSelected)break;
     if(row.chosen===''||used.has(+row.port))continue;
     row.use='backup';
     used.add(+row.port);
    }
    noResults=!ranked.length;
   }finally{running=false}
  }
  function metrics(r){
   const ms=value=>value==null?'—':value+' '+t('ms','мс');
   const {tcp_ms,udp_ms,median_ms}=r.result||{};
   return `<div class="lab-result" aria-live="polite">
    <span>TCP <b>${ms(tcp_ms)}</b></span><span>${datagram(r.method)} <b>${ms(udp_ms)}</b></span>
    ${r.result?measured(r.result)?`<b class="accent">${t('Score','Итог')} ${ms(median_ms)}</b>`:
     `<b class="error">${t('Incomplete','Не прошёл')}</b>`:''}</div>`;
  }
  function row(r,i){
   const n=i+1;
   const role={'':t('Exclude','Исключить'),primary:t('Primary','Основной'),backup:t('Backup','Резерв')};
   return `<div class="lab-row" data-lab-row="${i}" data-use="${r.use}">
    <label class="row"><input type="checkbox" data-lab="test" ${r.test?'checked':''} aria-label="${t('Test','Тестировать')} ${n}"><span>${t('Test','Тестировать')}</span>${n}</label>
    <input data-lab="port" inputmode="numeric" maxlength="5" aria-label="${t('Port','Порт')} ${n}" value="${esc(r.port)}">
    <div class="stack tight">
     ${desktop?`<select aria-label="${t('Protocol','Протокол')} ${n}" data-lab="protocol">${protocols(r.method)}</select>`:'<b>Shadowsocks 2022</b>'}
     ${isSS(r.method)?`<select aria-label="${t('Cipher','Шифр')} ${n}" data-lab="cipher">${cipherOptions(r.method)}</select>`:
      `<small>${details(r.method)}</small>`}
     ${portHint?`<small data-lab-hint>${portHint(pair(r))}</small>`:''}
    </div>
    ${metrics(r)}
    <select data-lab="use" aria-label="${t('Use','Выбор')} ${n}">${options(desktop?Object.keys(role):['','primary'],r.use,k=>role[k])}</select>
    <button class="ghost" type="button" data-lab="remove" ${rows.length===1?'disabled':''}
     aria-label="${t('Remove row','Убрать строку')} ${n}">${icon('close',16)}</button>
   </div>`;
  }
  function contents(){
   return `${desktop?`<div class="row">
     <button type="button" data-lab="auto">${t('Auto','Авто')} · ${auto.length}</button>
     <button type="button" data-lab="all">${t('All methods','Все методы')} · ${allowed.length}</button>
    </div>`:''}
    <div class="lab-head"><b>${t('Test','Тестировать')}</b><b>${t('Port','Порт')}</b>
    <b>${t('Protocol / cipher','Протокол / шифр')}</b><b>${t('Median','Медиана')}</b><b>${t('Use','Выбор')}</b></div>
    ${rows.map(row).join('')}
    <div class="split">
     <button type="button" data-lab="add" ${rows.length>=limit?'disabled':''}>${icon('plus',15)}${t('Add','Добавить')} · ${rows.length}/${limit}</button>
     ${ports.length?`<small>${portHint?t('Suggested ports','Предложенные порты'):t('Free ports','Свободные порты')} · ${ports.join(', ')}</small>`:''}
    </div>
    ${noResults?`<p class="error">${t('No channel passed both checks. Edit the candidates and try again.',
     'Ни один канал не прошёл обе проверки. Измените варианты и повторите испытания.')}</p>`:''}
    <small>${t('Three exchanges per transport. Lowest score wins. One permanent channel per port.',
     'По три обмена для каждого транспорта. Чем меньше итог, тем лучше. Один постоянный канал на порт.')}</small>
    ${cleaned?`<small class="row accent">${icon('check',15)}${t('Cleanups confirmed','Очистка подтверждена')} · ${cleaned}</small>`:''}`;
  }
  function bind(container){
   const box=container.querySelector('[data-lab-table]');
   if(!box)return;
   function update(field){
    if(running||busy||box.closest('[inert]')||!box.contains(field))return;
    const cmd=field.dataset.lab,index=+field.closest('[data-lab-row]')?.dataset.labRow;
    const r=rows[index];
    if(desktop&&(cmd==='auto'||cmd==='all'))preset(cmd==='all'?allowed:auto);
    else if(cmd==='add'){
     if(rows.length>=limit)return;
     const port=ports.find(p=>rows.every(r=>+r.port!==p))||rows.at(-1)?.port||24465;
     rows.push({port,method:allowed.find(m=>rows.every(r=>r.method!==m))||ss[0],test:true,use:''});
    }else if(!r)return;
    else if(cmd==='remove'){if(rows.length>1)rows.splice(index,1)}
    else if(cmd==='test'){
     r.test=field.checked;
     if(!r.test){r.use='';r.result=null;delete r.chosen}
    }else if(cmd==='use'){
     const wasBackup=r.use==='backup';
     r.use=field.value;
     if(measured(r.result))r.chosen=r.use;
     if(r.use)for(const other of rows){
      if(r!==other&&(r.use==='primary'&&other.use==='primary'||+other.port===+r.port)){
       other.use=wasBackup&&+r.port!==+other.port?'backup':'';
       if(measured(other.result))other.chosen=other.use;
      }
     }
    }else if(['port','cipher','protocol'].includes(cmd)){
     if(cmd==='port'){
      field.value=field.value.replace(/\D/g,'');
      r.port=field.value;
     }else r.method=field.value;
     r.result=null;
     delete r.chosen;
     if(attempted)r.use='';
    }else return;
    revision++;
    const active=field===document.activeElement;
    if(cmd==='port'){
     const line=field.closest('[data-lab-row]');
     line.dataset.use=r.use;
     line.querySelector('[data-lab=use]').value=r.use;
     line.querySelector('.lab-result').outerHTML=metrics(r);
     if(portHint)line.querySelector('[data-lab-hint]').innerHTML=portHint(pair(r));
    }else{
     box.innerHTML=contents();
     if(cmd!=='use')container.querySelector('.lab-preview').outerHTML=preview(testing());
     if(active)box.querySelector(`[data-lab-row="${index}"] [data-lab="${cmd}"]`)?.focus({preventScroll:true});
    }
    onEdit();
   }
   box.oninput=e=>{if(e.target.dataset.lab==='port')update(e.target)};
   box.onkeydown=e=>{if(e.key==='Enter'&&e.target.dataset.lab==='port')e.preventDefault()};
   box.onchange=e=>{if(e.target.dataset.lab!=='port')update(e.target)};
   box.onclick=e=>{const b=e.target.closest('button[data-lab]');if(b&&!b.disabled)update(b)};
  }
  function summary(){
   const winner=rows.find(r=>r.use==='primary'&&measured(r.result));
   return winner?`<div class="lab-target row"><span class="tile">${icon('pulse',22)}</span>
     <div class="grow stack tight"><b>${esc(label(winner.method))}</b><small>${details(winner.method)}</small>
     <span>${t('Three exchanges','Три обмена')} · ${t('Port','Порт')} ${esc(winner.port)}</span></div>
     ${metrics(winner)}</div>
    <small class="row accent">${icon('check',15)}${t('Cleanups confirmed','Очистка подтверждена')} · ${cleaned}</small>`:'';
  }
  return {tests,selected,run,invalidate,bind,summary,all,preview:()=>preview(testing()),
   html:()=>`<div class="lab stack" data-lab-table>${contents()}</div>`};
 }

 // A fresh pin check and login belong to a single operation. Even on
 // cancellation, discard secrets before detaching the form.
 function clearSecrets(){
  for(const field of modal.querySelectorAll('[data-lab-secret]'))field.value='';
 }
 window.addEventListener('pagehide',()=>{
  if(modal.querySelector('[data-form=lab-owner]'))closeModal();
 });
 function changeFields(record){
  const method=record.method??defaultCipher,desktop=!record.device&&(record.role??'direct')==='direct';
  return `<div class="cols lab-settings">
   <label>${t('New port','Новый порт')}<input type="number" name="new_port" min="1024" max="65535" required value="${esc(record.port)}"></label>
   ${desktop?`<label>${t('Protocol','Протокол')}<select name="protocol">${protocols(method)}</select></label>`:'<b>Shadowsocks 2022</b>'}
   <label data-cipher>${t('Cipher','Шифр')}<select name="method">${cipherOptions(method)}</select></label>
   <small data-engine></small>
   <label class="row"><input type="checkbox" name="rotate_key">${t('Rotate key','Сменить ключ')}</label>
  </div>
  <small data-inbound></small>
  <div hidden class="stack tight" data-uuid>
   <label>${t('New UUIDv4 · optional','Новый UUIDv4 · необязательно')}
    <input disabled type="password" maxlength="64" autocomplete="off" spellcheck="false" name="credential_uuid" data-lab-secret></label>
   <small>${t('Leave empty to generate a random UUID. Use only a fresh random UUIDv4. Rotation also replaces the CA, TLS name and keys.',
    'Оставьте пустым для автоматической генерации или укажите новый случайный UUIDv4. При смене обновятся также центр сертификации, имя TLS и ключи.')}</small>
  </div>
  ${record.device?`<label class="row error"><input type="checkbox" name="acknowledge_profiles" required>
    ${t('I will replace all device profiles. Old copies will stop working.',
     'Я заменю все профили устройства. Старые копии перестанут работать.')}</label>`:''}`;
 }
 function credentials(){
  return `<div class="stack tight">
   <label>${t('SSH login · root','Вход по SSH · root')}
    <select name="auth"><option value="password">${t('Password','Пароль')}</option><option value="private_key">${t('Private key','Приватный ключ')}</option></select>
   </label>
   <input type="password" data-lab-secret name="password" required maxlength="4096" autocomplete="off" aria-label="${t('Root password','Пароль root')}">
   <textarea hidden disabled data-lab-secret name="private_key" rows="4" required autocomplete="off" spellcheck="false" maxlength="65536"
    aria-label="${t('Unencrypted private key for root','Приватный ключ root без пароля')}"></textarea>
  </div>`;
 }
 function newMethod(fields){
  return fields.protocol&&!isSS(fields.protocol.value)?fields.protocol.value:fields.method.value;
 }
 function bindChoices(form,record){
  const fields=form.elements;
  let explicitRotation=false,previous;
  function refresh(){
   for(const name of ['password','private_key']){
    const field=fields[name];
    field.hidden=field.disabled=name!==fields.auth.value;
    if(field.hidden)field.value='';
   }
   if(!fields.new_port)return;
   const method=newMethod(fields),changed=method!==(record.method??defaultCipher);
   if(!fields.rotate_key.disabled)explicitRotation=fields.rotate_key.checked;
   fields.rotate_key.disabled=changed;
   fields.rotate_key.checked=changed||explicitRotation;
   form.querySelector('[data-cipher]').hidden=!isSS(method);
   const engine=form.querySelector('[data-engine]');
   engine.hidden=isSS(method);
   engine.innerHTML=details(method);
   form.querySelector('[data-inbound]').textContent=t('Check the new port in UFW and at the provider','Проверьте новый порт в UFW и у провайдера')+' · '+socket(method);
   const hide=!info(method)?.custom_uuid||!fields.rotate_key.checked;
   form.querySelector('[data-uuid]').hidden=fields.credential_uuid.disabled=hide;
   if(hide||method!==previous)fields.credential_uuid.value='';
   previous=method;
  }
  form.onchange=refresh;
  refresh();
 }
 function proposal(fields,record,pro){
  const method=newMethod(fields),new_port=+fields.new_port.value,rotate_key=fields.rotate_key.checked;
  const uuid=fields.credential_uuid.value;
  if(!info(method)||!portOK(new_port)||new_port===record.ssh_port)
   throw Error(t('Choose an available method and a free port different from SSH.','Выберите доступный метод и свободный порт, отличный от SSH.'));
  if(!rotate_key&&new_port===record.port)throw Error(t('Change the port or rotate the key.','Измените порт или смените ключ.'));
  if(uuid&&(!rotate_key||fields.credential_uuid.disabled||!info(method).custom_uuid||!randomId(uuid)||uuid.toLowerCase()===record.id.toLowerCase()))
   throw Error(t('Enter a new random UUIDv4 with hyphens.','Укажите новый случайный UUIDv4 с дефисами.'));
  return {new_port,method,rotate_key,acknowledge_profiles:!!fields.acknowledge_profiles?.checked,
   ...(uuid?{credential_uuid:uuid}:{}),...(pro?{pro}:{})};
 }
 function resolution(result,record){
  if(result?.id!==record.id||result.generation!==record.generation+1||!['committed','reverted'].includes(result.outcome)||
   typeof result.verified!=='boolean'||result.profiles_invalidated!==(result.outcome==='committed'&&!!record.device))
   throw new TypeError();
  return [
   result.outcome==='committed'?t('Changes saved.','Изменения сохранены.'):t('Previous settings restored.','Восстановлены прежние настройки.'),
   result.verified?t('Channel verified.','Канал проверен.'):t('Verification failed. Check the channel before use.','Проверка не пройдена. Проверьте канал перед использованием.'),
   result.profiles_invalidated?t('Replace all device profiles.','Замените все профили устройства.'):''
  ].join(' ').trim();
 }
 async function ownerAction({record,pro,current=()=>true,started=()=>{},done=()=>{}},cleanup){
  if(!session||isGuest()||!current())return;
  if(!cleanup&&!record.change_pending&&!info(record.method))return;
  const {id,server,ssh_port,port,fingerprint,generation,change_pending:pending}=record;
  const epoch=ownerEpoch,version=catalogVersion;
  const title=cleanup?t('Retry cleanup','Повторить очистку'):pending?t('Recover channel','Восстановить канал'):t('Edit channel','Изменить канал');
  const target=`<div class="lab-target row"><span class="tile">${icon('server')}</span>
   <div class="grow stack tight"><b>${esc(server)}:${esc(port)} · SSH ${esc(ssh_port)}</b>
    <small>${cleanup?t('Temporary service','Временная служба'):esc(label(record.method??defaultCipher))+
     (pending?' → '+esc(label(pending.method))+' · '+esc(pending.new_port)+' · '+
      (pending.rotate_key?t('Rotate key','Сменить ключ'):t('Keep key','Сохранить ключ')):'')}</small></div></div>`;
  const panel=(body,submit)=>{
   dialog(title,'lab-owner',target+body,submit);
   modal.scrollTop=0;
   return modal.querySelector('form');
  };
  const stillHere=form=>epoch===ownerEpoch&&form.isConnected&&modal.open;
  const unavailable=t('Status changed. Close this window and refresh.','Статус изменился. Закройте окно и обновите данные.');
  const checking=panel(`<p role="status">${t('Checking the SSH fingerprint…','Проверяем отпечаток SSH…')}</p>`);
  try{
   const pin=await api('vps/discover',{server,ssh_port});
   if(!stillHere(checking))return;
   if(!current()||pin?.fingerprint!==fingerprint||!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))throw Error();
  }catch{
   if(stillHere(checking))panel(`<p class="error">${t('Could not confirm the saved SSH host key. Check your provider console.',
    'Не удалось подтвердить сохранённый ключ SSH. Проверьте его в консоли провайдера.')}</p>`);
   return;
  }
  const confirm=panel(`<p>${t('Compare every character with the fingerprint in your VPS provider’s console. Stop if they differ.',
   'Сверьте каждый символ с отпечатком в консоли провайдера VPS. При несовпадении остановитесь.')}</p><code class="item lab-pin">${esc(fingerprint)}</code>`,
   t('Fingerprints match','Отпечатки совпадают'));
  confirm.onsubmit=event=>{
   event.preventDefault();event.stopPropagation();
   if(!current())return panel(`<p class="error">${unavailable}</p>`);
   const detail=cleanup?t('Only check and remove this temporary service. No new test will start.',
    'Проверим и удалим только эту временную службу. Новая проба не запустится.'):
    pending?t('Finish the interrupted change or restore the previous settings. The service may restart and interrupt connections.',
     'Завершим прерванное изменение или восстановим прежние настройки. Возможен перезапуск службы с обрывом соединений.'):
     t('The service will restart. Active connections may drop. A rollback can restart it again.',
      'Служба перезапустится. Текущие соединения могут оборваться. При откате возможен повторный перезапуск.');
   const form=panel((cleanup||pending?'':changeFields(record))+`<p class="lab-warning">${detail}</p>`+credentials(),
    cleanup||pending?title:t('Apply & restart','Применить и перезапустить'));
   bindChoices(form,record);
   form.onsubmit=async event=>{
    event.preventDefault();event.stopPropagation();
    if(!stillHere(form))return;
    if(!current()||!cleanup&&!pending&&version!==catalogVersion){clearSecrets();return panel(`<p class="error">${unavailable}</p>`)}
    const fields=form.elements;
    let input;
    try{
     input=cleanup?{id,server,ssh_port,fingerprint}:{id,expected_generation:generation,fingerprint,
      ...(pending?{change_id:pending.change_id}:proposal(fields,record,pro))};
    }catch(error){clearSecrets();return report(error)}
    const auth=fields.auth.value;
    input[auth]=fields[auth].value;
    clearSecrets();
    const request=api(cleanup?'vps/trial-cleanup':pending?'vps/reconcile':'vps/change',input);
    delete input[auth];delete input.credential_uuid;
    const wait=panel(`<p role="status">${t('Waiting for confirmation…','Ждём подтверждения…')}</p>`);
    started();
    let message,failed=false;
    try{
     const result=await request;
     if(cleanup){
      if(result?.ok!==true||result.cleanup_confirmed!==true)throw new TypeError();
      message=t('Cleanup confirmed.','Очистка подтверждена.');
     }else message=resolution(result,record);
    }catch(error){
     failed=true;
     message=error.message?.startsWith('Root login failed.')?t('Root login failed. Check your credentials.','Не удалось войти как root. Проверьте данные для входа.'):
      cleanup&&error.message?.startsWith('Cleanup unconfirmed. A listener still occupies the trial port.')?
       t('Cleanup unconfirmed. Another service may be listening on the port. Check the VPS before retrying.',
        'Очистка не подтверждена. Порт может занимать другая служба. Проверьте VPS перед повтором.'):
      cleanup?cleanError():t('Change unconfirmed. Check channel status before retrying.',
       'Изменение не подтверждено. Перед повтором проверьте состояние канала.');
    }
    if(epoch!==ownerEpoch)return;
    const open=stillHere(wait);
    if(open)closeModal();
    await done({failed,message});
    if(open&&epoch===ownerEpoch)notify(message);
   };
  };
 }
 return {get methods(){return methods},get ss(){return ss},get auto(){return auto},get version(){return catalogVersion},
  defaultCipher,info,isSS,label,protocol,transport,socket,free,details,preview,seed,create,protocols,cipherOptions,statusOK,PortBusy,
  edit:args=>ownerAction(args,false),cleanup:args=>ownerAction(args,true),clearSecrets};
})();

// Shared by the direct wizard and the Pro board. A measured row belongs to
// exactly one port and method. Trial UUIDs never become installation IDs.
const channelLab=(()=>{
 const methods=Object.freeze(['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm',
  '2022-blake3-chacha20-poly1305','vless-tls']);
 const ss=methods.slice(0,3),vless=methods[3];
 const label=method=>['AES-256-GCM','AES-128-GCM','ChaCha20-Poly1305','VLESS TLS'][methods.indexOf(method)]||'—';
 const protocol=method=>method===vless?'VLESS TLS':'Shadowsocks 2022';
 const transport=method=>method===vless?'TCP + XUDP':'TCP + UDP';
 const seed=(port,desktop=true)=>(desktop?methods:ss).map(method=>({port,method}));
 const options=(values,current,title)=>values.map(v=>
  `<option value="${esc(v)}" ${v===current?'selected':''}>${esc(title(v))}</option>`).join('');
 const cipherOptions=method=>options(ss,method,label);
 const protocols=method=>options([ss[0],vless],method===vless?vless:ss[0],protocol);
 const portOK=n=>Number.isInteger(n)&&n>=1024&&n<=65535;
 const randomId=id=>typeof id==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4})-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id);
 // Missing recovery data cannot establish that the previous operation finished.
 const statusOK=s=>typeof s?.busy==='boolean'&&Array.isArray(s.trial_pending)&&s.trial_pending.every(r=>
  randomId(r?.id)&&r.server&&portOK(r.port)&&Number.isInteger(r.ssh_port)&&r.fingerprint)&&
  Array.isArray(s.installations)&&s.installations.every(r=>r?.change_pending===null||
   randomId(r?.change_pending?.change_id)&&portOK(r.change_pending.new_port)&&methods.includes(r.change_pending.method)&&
   Number.isInteger(r.generation)&&r.generation>0&&typeof r.change_pending.rotate_key==='boolean');
 const cleanError=()=>t('Trial interrupted. Check status and confirm cleanup before retrying.',
  'Проба прервана. Перед повтором проверьте состояние и убедитесь, что очистка завершена.');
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

 function create({channels,desktop=true,limit=6,uniqueMethod=false,suggested=[],onEdit=()=>{}}){
  const allowed=desktop?methods:ss;
  const ports=[...new Set(suggested.map(p=>p.port??p).filter(portOK))];
  const rows=channels.map((c,i)=>({...pair(c),test:true,
   use:!i?'primary':desktop&&!channels.slice(0,i).some(other=>other.port===c.port)?'backup':''}));
  let attempted=false,running=false,revision=0,cleaned=0,noResults=false;
  function validate(list,trial){
   const keys=new Set();
   if(!list.length||list.length>limit||list.some(c=>!portOK(+c.port)||!allowed.includes(c.method)))
    throw Error(t('Choose a channel and a port from 1024 to 65535.','Выберите канал и порт от 1024 до 65535.'));
   for(const c of list){
    const key=trial?(uniqueMethod?c.method:c.port+'-'+c.method):+c.port;
    if(keys.has(key))throw Error(!trial?t('Use a different port for each permanent channel.','Для установки нужны разные порты.'):
     uniqueMethod?t('Test each cipher and VLESS only once per comparison.','Каждый шифр и VLESS можно проверить только один раз за сравнение.'):
      t('Choose distinct port and method pairs.','Выберите разные сочетания порта и метода.'));
    keys.add(key);
   }
   return list.map(pair);
  }
  function tests(){return validate(rows.filter(r=>r.test),true)}
  function selected(manual=false){
   const first=rows.find(r=>r.use==='primary');
   if(!first)throw Error(t('Select a primary channel.','Выберите основной канал.'));
   const backups=rows.filter(r=>r.use==='backup');
   const chosen=[first,...backups.sort((a,b)=>measured(a.result)&&measured(b.result)?rank(a,b):0)];
   if(!manual&&chosen.some(r=>!measured(r.result)))
    throw Error(t('Test the selected channels first.','Сначала проверьте выбранные каналы.'));
   return validate(chosen,false);
  }
  async function run({send,current=()=>true,progress=()=>{}}){
   if(running)throw Error(cleanError());
   const channels=tests(),list=rows.filter(r=>r.test),seen=new Set(),start=revision;
   const check=()=>{if(start!==revision||!current())throw Error(cleanError())};
   check();
   attempted=running=true;
   noResults=false;
   cleaned=0;
   for(const row of rows){row.use='';if(row.test)row.result=null}
   try{
    for(const [index,c] of channels.entries()){
     progress(index,channels.length);
     check();
     const reply=await send(channels,index);
     check();
     list[index].result=accept(reply,c,seen);
     cleaned++;
    }
    const used=new Set();
    for(const row of list.filter(r=>measured(r.result)).sort(rank)){
     if(used.has(+row.port))continue;
     row.use=used.size?'backup':'primary';
     used.add(+row.port);
     if(!desktop)break;
    }
    noResults=used.size===0;
   }finally{running=false}
  }
  function metrics(r){
   const ms=value=>value==null?'—':value+' '+t('ms','мс');
   const {tcp_ms,udp_ms,median_ms}=r.result||{};
   return `<div class="lab-result" aria-live="polite">
    <span>TCP <b>${ms(tcp_ms)}</b></span><span>${r.method===vless?'XUDP':'UDP'} <b>${ms(udp_ms)}</b></span>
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
     ${r.method===vless?'<small>TLS 1.3 · XUDP</small>':
      `<select aria-label="${t('Cipher','Шифр')} ${n}" data-lab="cipher">${cipherOptions(r.method)}</select>`}
    </div>
    ${metrics(r)}
    <select data-lab="use" aria-label="${t('Use','Выбор')} ${n}">${options(desktop?Object.keys(role):['','primary'],r.use,k=>role[k])}</select>
    <button class="ghost" type="button" data-lab="remove" ${rows.length===1?'disabled':''}
     aria-label="${t('Remove row','Убрать строку')} ${n}">${icon('close',16)}</button>
   </div>`;
  }
  function contents(){
   return `<div class="lab-head"><b>${t('Test','Тестировать')}</b><b>${t('Port','Порт')}</b>
    <b>${t('Protocol / cipher','Протокол / шифр')}</b><b>${t('Median','Медиана')}</b><b>${t('Use','Выбор')}</b></div>
    ${rows.map(row).join('')}
    <div class="split">
     <button type="button" data-lab="add" ${rows.length>=limit?'disabled':''}>${icon('plus',15)}${t('Add','Добавить')} · ${rows.length}/${limit}</button>
     ${ports.length?`<small>${t('Free ports','Свободные порты')} · ${ports.join(', ')}</small>`:''}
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
    if(cmd==='add'){
     if(rows.length>=limit)return;
     const port=ports.find(p=>rows.every(r=>+r.port!==p))||rows.at(-1)?.port||24465;
     rows.push({port,method:allowed.find(m=>rows.every(r=>r.method!==m))||ss[0],test:true,use:''});
    }else if(!r)return;
    else if(cmd==='remove'){if(rows.length>1)rows.splice(index,1)}
    else if(cmd==='test'){
     r.test=field.checked;
     if(!r.test)r.use='';
    }else if(cmd==='use'){
     r.use=field.value;
     if(r.use)for(const other of rows){
      if(r!==other&&(r.use==='primary'&&other.use==='primary'||+other.port===+r.port))other.use='';
     }
    }else if(['port','cipher','protocol'].includes(cmd)){
     if(cmd==='port'){
      field.value=field.value.replace(/\D/g,'');
      r.port=field.value;
     }else r.method=field.value;
     r.result=null;
     if(attempted)r.use='';
    }else return;
    revision++;
    const active=field===document.activeElement;
    if(cmd==='port'){
     const line=field.closest('[data-lab-row]');
     line.dataset.use=r.use;
     line.querySelector('[data-lab=use]').value=r.use;
     line.querySelector('.lab-result').outerHTML=metrics(r);
    }else{
     box.innerHTML=contents();
     if(active)box.querySelector(`[data-lab-row="${index}"] [data-lab="${cmd}"]`)?.focus({preventScroll:true});
    }
    onEdit();
   }
   box.oninput=e=>{if(e.target.dataset.lab==='port')update(e.target)};
   box.onchange=e=>{if(e.target.dataset.lab!=='port')update(e.target)};
   box.onclick=e=>{const b=e.target.closest('button[data-lab]');if(b&&!b.disabled)update(b)};
  }
  function summary(){
   const winner=rows.find(r=>r.use==='primary'&&measured(r.result));
   return winner?`<div class="lab-target row"><span class="tile">${icon('pulse',22)}</span>
     <div class="grow stack tight"><b>${protocol(winner.method)} · ${winner.method===vless?'TLS 1.3':label(winner.method)}</b>
     <span>${t('Three exchanges','Три обмена')} · ${t('Port','Порт')} ${esc(winner.port)}</span></div>
     ${metrics(winner)}</div>
    <small class="row accent">${icon('check',15)}${t('Cleanups confirmed','Очистка подтверждена')} · ${cleaned}</small>`:'';
  }
  return {tests,selected,run,bind,summary,html:()=>`<div class="lab stack" data-lab-table>${contents()}</div>`};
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
  const method=record.method??ss[0],desktop=!record.device&&(record.role??'direct')==='direct';
  return `<div class="cols lab-settings">
   <label>${t('New port','Новый порт')}<input type="number" name="new_port" min="1024" max="65535" required value="${esc(record.port)}"></label>
   ${desktop?`<label>${t('Protocol','Протокол')}<select name="protocol">${protocols(method)}</select></label>`:'<b>Shadowsocks 2022</b>'}
   <label data-cipher>${t('Cipher','Шифр')}<select name="method">${cipherOptions(method)}</select></label>
   <small data-tls>TLS 1.3 · TCP + XUDP</small>
   <label class="row"><input type="checkbox" name="rotate_key">${t('Rotate key','Сменить ключ')}</label>
  </div>
  <div class="stack tight" data-uuid>
   <label>${t('New UUIDv4 · optional','Новый UUIDv4 · необязательно')}
    <input type="password" maxlength="64" autocomplete="off" spellcheck="false" name="vless_uuid" data-lab-secret></label>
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
 function newMethod(fields){return fields.protocol?.value===vless?vless:fields.method.value}
 function bindChoices(form,record){
  const fields=form.elements;
  let explicitRotation=false;
  function refresh(){
   for(const name of ['password','private_key']){
    const field=fields[name];
    field.hidden=field.disabled=name!==fields.auth.value;
    if(field.hidden)field.value='';
   }
   if(!fields.new_port)return;
   const method=newMethod(fields),changed=method!==(record.method??ss[0]);
   if(!fields.rotate_key.disabled)explicitRotation=fields.rotate_key.checked;
   fields.rotate_key.disabled=changed;
   fields.rotate_key.checked=changed||explicitRotation;
   form.querySelector('[data-cipher]').hidden=method===vless;
   form.querySelector('[data-tls]').hidden=method!==vless;
   const hide=method!==vless||!fields.rotate_key.checked;
   form.querySelector('[data-uuid]').hidden=fields.vless_uuid.disabled=hide;
   if(hide)fields.vless_uuid.value='';
  }
  form.onchange=refresh;
  refresh();
 }
 function proposal(fields,record,pro){
  const method=newMethod(fields),new_port=+fields.new_port.value,rotate_key=fields.rotate_key.checked;
  const uuid=fields.vless_uuid.value;
  if(!rotate_key&&new_port===record.port)throw Error(t('Change the port or rotate the key.','Измените порт или смените ключ.'));
  if(uuid&&(!randomId(uuid)||uuid.toLowerCase()===record.id))
   throw Error(t('Enter a new random UUIDv4 with hyphens.','Укажите новый случайный UUIDv4 с дефисами.'));
  return {new_port,method,rotate_key,acknowledge_profiles:!!fields.acknowledge_profiles?.checked,
   ...(uuid?{vless_uuid:uuid}:{}),...(pro?{pro}:{})};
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
  const {id,server,ssh_port,port,fingerprint,generation,change_pending:pending}=record;
  const epoch=ownerEpoch;
  const title=cleanup?t('Retry cleanup','Повторить очистку'):pending?t('Recover channel','Восстановить канал'):t('Edit channel','Изменить канал');
  const target=`<div class="lab-target row"><span class="tile">${icon('server')}</span>
   <div class="grow stack tight"><b>${esc(server)}:${esc(port)} · SSH ${esc(ssh_port)}</b>
    <small>${cleanup?t('Temporary service','Временная служба'):label(record.method??ss[0])+
     (pending?' → '+label(pending.method)+' · '+esc(pending.new_port)+' · '+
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
    if(!current()){clearSecrets();return panel(`<p class="error">${unavailable}</p>`)}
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
    delete input[auth];delete input.vless_uuid;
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
 return {methods,label,protocol,transport,seed,create,protocols,cipherOptions,statusOK,
  edit:args=>ownerAction(args,false),cleanup:args=>ownerAction(args,true),clearSecrets};
})();

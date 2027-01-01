// Only a manual refresh or enabling automatic checks can start registry I/O.
// A preview sends a numeric destination to the authenticated loopback API.
const geoPage=(()=>{
 let open=false,data,poll,expiry,pending='',sequence=0,offline=false,decision='',fields;
 function reset(){
  clearTimeout(poll);clearTimeout(expiry);sequence++;
  open=offline=false;data=fields=null;pending=decision='';
 }
 // Polling can be late, especially after suspension or a slow preview.
 // The local clock can invalidate a result but never authorize one.
 function checkExpiry(){
  clearTimeout(expiry);
  if(!data)return;
  const now=Date.now(),left=data.expires_at*1000-now;
  if(data.fresh&&now>=data.checked_at*1000&&left>0){
   expiry=setTimeout(checkExpiry,left);
   return;
  }
  if(data.fresh||decision==='ru_direct'){
   data.fresh=false;
   if(decision==='ru_direct')decision='';
   paint();
  }
 }
 document.addEventListener('visibilitychange',checkExpiry);
 window.addEventListener('focus',checkExpiry);
 function toggle(){
  return btn('geo-open','GeoRU','globe','','',`aria-expanded="${open}"`);
 }
 function problem(code){
  return ({
   source:t('Could not reach both registries. Check your connection.','Не удалось получить обе копии реестра. Проверьте соединение.'),
   disagreement:t('The APNIC mirror differs from RIPE NCC. Try again later.','Копии RIPE NCC и APNIC различаются. Повторите позже.'),
   invalid:t('The file or its address coverage failed validation.','Файл или охват адресов не прошли проверку.'),
   rollback:t('Older or conflicting data was rejected.','Отклонена более старая или конфликтующая версия.'),
   time:t('Check the system clock. The registry date is outside the allowed window.','Проверьте системное время. Дата реестра вне допустимого срока.'),
   storage:t('Check access to the private geo folder and free space.','Проверьте доступ к папке geo и свободное место.'),
   integrity:t('The local copy failed verification. Inspect the geo folder.','Локальная копия не прошла проверку. Проверьте папку geo.'),
   busy:t('Another update is running.','Другое обновление ещё выполняется.')
  })[code]||t('Update failed.','Обновить не удалось.');
 }
 function source(){
  if(offline)return `<div class="split"><p class="error">${t('Status unavailable. Check the console.','Статус недоступен. Проверьте консоль.')}</p>
   ${btn('geo-retry',t('Retry','Повторить'),'refresh')}</div>`;
  if(!data)return `<p>${t('Reading local status…','Проверяем локальную базу…')}</p>`;
  const {automatic,fresh,version,ranges,checked_at,expires_at,next_check,error}=data;
  const updating=data.updating||pending==='refresh';
  const status=fresh?t('Current','Актуальна'):version?t('Out of date','Устарела'):t('No data','Нет базы');
  const metric=(label,value)=>`<div><dt>${label}</dt><dd>${esc(value)}</dd></div>`;
  const when=sec=>sec?dateTime(sec):'—';
  return `<div class="split">
   <div class="row"><h2>GeoRU</h2><span class="badge ${fresh?'':version?'stale':'empty'}">${status}</span></div>
   ${btn('geo-refresh',updating?t('Updating…','Обновляем…'):t('Update GeoRU','Обновить GeoRU'),'refresh','','',updating||pending?'disabled':'')}
  </div>
  <dl>${metric(t('Version','Версия'),version||'—')}
      ${metric(t('IPv4 ranges','Диапазоны IPv4'),ranges.toLocaleString(t('en-GB','ru-RU')))}
      ${metric(t('Last successful check','Успешная проверка'),when(checked_at))}
      ${metric(t('Valid until','Действует до'),when(expires_at))}</dl>
  <div class="stack tight">
   <label class="row"><input type="checkbox" id="geo-auto" ${automatic?'checked':''} ${pending?'disabled':''}>
    ${t('Check daily while this console runs','Обновлять раз в сутки до закрытия консоли')}</label>
   ${error&&!updating?`<p class="error">${problem(error)} ${fresh?t('The previous version is still valid.','Предыдущая версия ещё действует.'):''}</p>`:''}
   <small>RIPE NCC · APNIC${next_check&&!updating?` · ${error?t('Retry','Повтор'):t('Next check','Следующая проверка')} ${esc(when(next_check))}`:''}</small>
  </div>`;
 }
 function response(){
  const labels={
   ru_direct:t('Direct via ISP · preview only','Напрямую через провайдера · только модель'),
   tunnel:t('Via VPN','Через VPN'),local:t('Local route','Локальный маршрут'),
   blocked:t('Blocked','Заблокировано'),relay_only:t('Reserved for a relay','Адрес зарезервирован для VPS'),
   invalid:t('Enter a numeric IP address and a port from 1 to 65535.','Введите IP-адрес и порт от 1 до 65535.')
  };
  return decision?labels[decision]:!data?.fresh?t('Direct routing needs a current registry.','Для прямого маршрута нужна актуальная база.'):
   t('The address stays on this computer.','Адрес остаётся на этом компьютере.');
 }
 function view(){
  if(!open)return '';
  return `<div class="geo card sim">
   <section class="stack pad" id="geo-source" aria-live="polite">${source()}</section>
   <section class="stack pad"><div class="stack tight">
    <h2>${t('Route preview','Предпросмотр маршрута')}</h2>
    <p>${t('RU reflects IP registration, not physical location. This preview does not change the live VPN.','RU определяется по регистрации IP, не по фактической геолокации. Предпросмотр не меняет работающий VPN.')}</p>
   </div>
   <form id="geo-check" autocomplete="off">
    <label>IP<input name="ip" value="${esc(fields?.ip||'')}" placeholder="192.0.2.10" maxlength="45" required spellcheck="false" autocapitalize="off"></label>
    <label>${t('Port','Порт')}<input type="number" name="port" min="1" max="65535" value="${esc(fields?.port??443)}" required></label>
    <label>${t('Protocol','Протокол')}<select name="transport"><option value="tcp">TCP</option>
     <option value="udp" ${fields?.transport==='udp'?'selected':''}>UDP</option></select></label>
    <button ${pending?'disabled':''}>${t('Check IP','Проверить IP')}</button>
   </form>
   <output id="geo-result" class="${color()}">${response()}</output>
   </section>
  </div>`;
 }
 function color(){return decision==='invalid'?'error':decision?'accent':'muted'}
 function paint(){
  const sourceBox=$('#geo-source');
  if(!sourceBox)return;
  const markup=source();
  if(sourceBox.innerHTML!==markup)sourceBox.innerHTML=markup;
  $('#geo-check button').disabled=!!pending;
  const result=$('#geo-result');
  result.textContent=response();result.className=color();
 }
 async function request(action='',body){
  if(!open||pending)return;
  const ticket=++sequence,original=fields;
  clearTimeout(poll);
  pending=action;
  if(action)paint();
  try{
   const next=await api(action?'georu/'+action:'georu',body);
   if(sequence!==ticket)return;
   const status=next.status||next;
   if(action==='preview')decision=fields===original?next.decision:'';
   else if(status.version!==data?.version||status.fresh!==data?.fresh)decision='';
   data=status;offline=false;checkExpiry();
  }catch(error){
   if(sequence!==ticket)return;
   if(action==='preview'&&[400,422].includes(error.status)){
    decision=fields===original?'invalid':'';
   }else{offline=true;decision=''}
  }
  if(sequence!==ticket)return;
  pending='';paint();
  const delay=offline?5000:data?.updating?1000:30000;
  poll=setTimeout(()=>request(),delay);
 }
 function action(name){
  if(name==='geo-open'){
   if(open){reset();render();return}
   open=true;render();request();
  }else if(name==='geo-refresh')request('refresh',{});
  else if(name==='geo-retry')request();
 }
 function check(form){
  const values=new FormData(form);
  request('preview',{ip:String(values.get('ip')).trim(),port:Number(values.get('port')),transport:values.get('transport')});
 }
 document.addEventListener('input',event=>{
  if(event.target.form?.id!=='geo-check')return;
  fields=Object.fromEntries(new FormData(event.target.form));
  if(decision){decision='';paint()}
 });
 document.addEventListener('change',event=>{
  if(event.target.id==='geo-auto'&&!busy&&!modal.open)request('auto',{enabled:event.target.checked});
 });
 return {reset,toggle,view,action,check};
})();

'use strict';
const $ = id => document.getElementById(id);
const positions = [{x:50,y:8},{x:83,y:24},{x:91,y:58},{x:69,y:86},{x:31,y:86},{x:9,y:58},{x:17,y:24}];
const symbols = {trigger:'↵',chatgpt:'✳',session:'◇',qwen:'Q',tools:'⌘',observer:'◎',decision:'↻'};
const labels = {running:'Выполняется',ready:'Готов',manual:'Ручной',external:'Внешний',offline:'Недоступен',unknown:'Неизвестно',completed:'Завершена',failed:'Ошибка',stalled:'Зависла',succeeded:'Успешно'};
let token = sessionStorage.getItem('cybernova_panel_token') || 'demo';
let last = null;
let polling = false;
let badAuth = false;
// --- Harness diagnostics: read-only projection of /api/status.harness ---
function harnessDash(v){return (v===null||v===undefined||v==='')?'—':v;}
function renderHarness(h){
  const state=$('harnessState');
  if(!state)return;
  if(!h||typeof h!=='object'){state.textContent='НЕТ ДАННЫХ';state.className='pill';return;}
  const live=h.available===true;
  state.textContent=live?'ЖИВОЙ ЖУРНАЛ':'НЕТ ЖУРНАЛА';
  state.className='pill '+(live?'status-ok':'status-muted');
  const cat=h.tool_catalog||{};
  setText('harnessTools',harnessDash(cat.discovered)+' / '+harnessDash(cat.advertised)+' / '+harnessDash(cat.omitted));
  const ev=h.events||{},er=h.errors||{};
  setText('harnessEvents',harnessDash(ev.total===undefined?0:ev.total));
  setText('harnessEventsFoot','записей, прочее: '+harnessDash(ev.other===undefined?0:ev.other));
  setText('harnessErrors',harnessDash(er.total===undefined?0:er.total));
  setText('harnessErrorsFoot',(er.total||0)>0?'требуют внимания':'ошибок нет');
  setText('harnessJournal',live?'OK':'—');
  setText('harnessJournalFoot',h.reason?String(h.reason):('файлов: '+harnessDash((h.files||[]).length)));
  const list=$('harnessList');
  if(!list)return;
  list.replaceChildren();
  const rows=[];
  (er.recent||[]).slice(0,4).forEach(function(e){const c=Object.assign({},e);c.isError=true;rows.push(c);});
  (ev.recent||[]).slice(0,6).forEach(function(e){if(rows.length<8)rows.push(e);});
  if(!rows.length){list.append(el('p','empty','Нет записей журнала.'));return;}
  rows.forEach(function(e){
    const row=el('div','event-row');
    row.append(el('i','timeline-point'+(e.isError?' point-red':'')));
    const box=el('div','event-text');
    box.append(el('strong','',String(e.event||'event').replace(/_/g,' ').toUpperCase()));
    box.append(el('span','',fmtDate(e.time)+' · '+(e.isError?'ОШИБКА':'событие')));
    row.append(box);
    list.append(row);
  });
}
const harnessBaseRender=render;
render=function(data){harnessBaseRender(data);try{renderHarness((data||{}).harness);}catch(_e){}};
function el(tag, cls='', text='') {const n=document.createElement(tag); if(cls)n.className=cls; if(text!==undefined)n.textContent=text; return n;}
function setText(id,text){$(id).textContent=String(text ?? '—');}
function fmtDate(v){if(!v)return '—';const d=new Date(typeof v==='number'?v*1000:v);return isNaN(d.valueOf())?'—':d.toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'medium'});}
function alertMessage(text, error=false){const a=$('alert');a.hidden=false;a.textContent=text;a.className='alert'+(error?' alert-error':'');}
function badgeClass(state){return state==='running'?'status-active':state==='completed'||state==='succeeded'||state==='ready'?'status-ok':state==='failed'||state==='stalled'||state==='offline'?'status-error':'status-muted';}
function buildRing(nodes){const root=$('ringNodes');root.replaceChildren();nodes.forEach((n,i)=>{const div=el('div','ring-node '+badgeClass(n.state));const p=positions[i]||{x:50,y:50};div.style.left=p.x+'%';div.style.top=p.y+'%';const mark=el('div','node-symbol',symbols[n.id]||'◈');const title=el('div','node-title',n.name);const detail=el('div','node-detail',n.note||n.role);const dot=el('i','node-state-dot');div.append(mark,title,detail,dot);div.title=n.role+' — '+(labels[n.state]||n.state);root.append(div);});}
function rowSession(s){const row=el('div','session-row');const sym=el('span','session-state '+badgeClass(s.state),s.passed?'✓':s.state==='running'?'◉':'!');const box=el('div','session-copy');box.append(el('strong','',s.id.length===32?s.id.slice(0,12)+'…':s.id),el('span','',`${fmtDate(s.started_at)} · Qwen: ${s.qwen_actions ?? '—'} действий · Evidence: ${s.evidence ?? '—'}`));const status=el('span','row-status '+badgeClass(s.passed?'completed':s.state),s.state==='completed'?(s.passed?'PASS':'FAILED'):(labels[s.state]||s.state));row.append(sym,box,status);return row;}
function rowEvent(e){const row=el('div','event-row');row.append(el('i','timeline-point '+(e.type==='failed'?'point-red':'')));const content=el('div','event-text');content.append(el('strong','',e.type.replace(/_/g,' ').toUpperCase()),el('span','',`Agent ${e.id.slice(0,8)} · ${fmtDate(e.time)}`));row.append(content);return row;}
function render(data){last=data;const status=data.summary||{};setText('statSessions',status.sessions??'—');setText('statPassed',status.passed??'—');setText('statFailed',status.failed??'—');const q=(data.checks||{}).qwen||{};setText('statQwen',!q.reachable?'OFFLINE':q.installed?'READY':'NO MODEL');setText('qwenDescription',q.loaded?'Модель загружена в GPU':q.installed?'Модель установлена, ожидает запроса':'Нет соединения с Ollama');setText('qwenBadge',!q.reachable?'Offline':q.loaded?'Loaded':'Ready');$('qwenBadge').className='participant-status '+(!q.reachable?'status-error':'status-ok');const active=(data.sessions||[]).some(s=>s.state==='running');setText('sessionDescription',active?'Работает исследовательская сессия':'Ожидает локальное задание');setText('sessionBadge',active?'Running':'Idle');$('sessionBadge').className='participant-status '+(active?'status-active':'status-muted');$('connection').className='conn connected';$('connection').innerHTML='<i></i> API ONLINE';setText('syncStamp',fmtDate(data.generated_at));setText('footTime','Обновлено: '+fmtDate(data.generated_at));setText('ringMode',data.mode==='DEMO'?'ДЕМОНСТРАЦИЯ':active?'ЦИКЛ ВЫПОЛНЯЕТСЯ':'ЛОКАЛЬНЫЙ РЕЖИМ');setText('coreState',data.mode==='DEMO'?'ДЕМО-ДАННЫЕ':active?'QWEN ВЫПОЛНЯЕТ':'ОЖИДАНИЕ ЗАДАНИЯ');buildRing(data.ring||[]);const ss=$('sessionList');ss.replaceChildren();(data.sessions||[]).forEach(s=>ss.append(rowSession(s)));if(!(data.sessions||[]).length)ss.append(el('p','empty','Нет доступных сессий'));setText('sessionCount',(data.sessions||[]).length+' записей');const ev=$('eventList');ev.replaceChildren();(data.events||[]).slice(0,7).forEach(e=>ev.append(rowEvent(e)));if(!(data.events||[]).length)ev.append(el('p','empty','Нет новых событий в журнале'));const a=(data.checks||{}).latest_agent||{};setText('agentState',a.state||'Нет данных');setText('agentTask',a.project||'—');setText('agentStep',a.step||'—');setText('agentError',a.error||'Не обнаружена');const allowed=data.capabilities?.local_session_start===true&&!active;const start=$('startSession');start.disabled=!allowed;start.title=data.mode==='DEMO'?'Демонстрация: запуск отключён':allowed?'Запустить только local_qwen_baseline':'Для запуска требуется --enable-start или завершение текущей сессии';if(data.mode==='DEMO'){alertMessage('ДЕМОНСТРАЦИЯ: показаны примерные данные. С Vast соединение не установлено.');}else if($('alert').className==='alert' && $('alert').textContent.includes('ДЕМОНСТРАЦИЯ')){$('alert').hidden=true;}}
async function api(path,method='GET'){const req={method,headers:{'X-Cybernova-Token':token}};if(method==='POST'){req.headers['Content-Type']='application/json';req.body='{}';}const res=await fetch(path,req);const data=await res.json();if(res.status===401){badAuth=true;$('authOverlay').hidden=false;throw Error('Неверный токен доступа');}if(!res.ok)throw Error(data.reason||data.error||'HTTP '+res.status);return data;}
async function refresh(){if(polling)return;polling=true;try{const d=await api('/api/status');badAuth=false;$('authOverlay').hidden=true;render(d);}catch(e){if(!badAuth){$('connection').className='conn offline';$('connection').innerHTML='<i></i> НЕТ СВЯЗИ';alertMessage('Снимок не получен: '+e.message,true);}}finally{polling=false;}}
$('authForm').addEventListener('submit',e=>{e.preventDefault();token=$('tokenInput').value.trim();sessionStorage.setItem('cybernova_panel_token',token);badAuth=false;refresh();});
$('refresh').addEventListener('click',refresh);
$('startSession').addEventListener('click',async()=>{if(!last?.capabilities?.local_session_start)return; if(!confirm('Запустить одну фиксированную локальную Qwen-сессию? Внешние цели не проверяются.'))return;const b=$('startSession');b.disabled=true;try{const r=await api('/api/session/start','POST');alertMessage('Запущена локальная сессия '+(r.session_id||''));await refresh();}catch(e){alertMessage('Запуск отклонён: '+e.message,true);await refresh();}});
$('copySummary').addEventListener('click',async()=>{if(!last)return;const c=last.checks||{};const s=last.summary||{};const msg=`Cybernova (${last.mode}) ${last.generated_at}\nСессий: ${s.sessions}, успешных: ${s.passed}, ошибок: ${s.failed}\nUpdater: ${c.updater?.state||'unknown'}\nQwen: ${c.qwen?.reachable?'Ollama online':'offline'}\nПоследняя сессия: ${c.latest_session?.id||'нет'}, ${c.latest_session?.state||'—'}\nAgent: ${c.latest_agent?.state||'—'}; ${c.latest_agent?.error||'без ошибки'}\nScope: ${last.scope}`;try{await navigator.clipboard.writeText(msg);alertMessage('Сводка скопирована. Можно вставить её в обычный ChatGPT.');}catch{alertMessage('Не удалось скопировать: браузер запретил буфер обмена.',true);}});
refresh();setInterval(refresh,5000);
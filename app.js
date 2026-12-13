const $ = id => document.getElementById(id);
let devices=[], selected='', admin=false, generation=0;
const escapeText = v => String(v ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const date = stamp => stamp ? new Date(stamp*1000).toLocaleString() : '—';
const form = id => Object.fromEntries(new FormData($(id)));
function report(err){
 if($('modal').open) return document.querySelector('output').textContent=err.message;
 $('notice').textContent=err.message;
 $('notice').hidden=false;
}
window.addEventListener('unhandledrejection',e=>report(e.reason));
async function api(path,data){
 const r=await fetch('/'+path,data?{method:'POST',headers:{'Content-Type':'application/json','X-Stratum':'1'},body:JSON.stringify(data)}:{});
 if(r.status===401 && path!=='login'){
   if(!$('shell').hidden) location.reload();
   return null;
 }
 if(!r.ok)throw Error((await r.json()).detail || 'Request failed');
 return r.json();
}
function table(headers,rows){
 return '<table><thead><tr>'+headers.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+rows.map(row=>'<tr>'+row.map(cell=>'<td>'+cell+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
}
function status(d){
 if(!d.latest.stamp)return 'pending';
 if(d.due && Date.now()/1000>d.due+60)return 'stale';
 return d.latest.status;
}
function draw(){
 const q=$('search').value.toLowerCase();
 const rows=devices.filter(d=>(!$('site').value||d.site===$('site').value)&&[d.site,d.name,d.address,d.latest.model,d.latest.release].join(' ').toLowerCase().includes(q));
 const count=s=>rows.filter(d=>status(d)===s).length;
 $('metrics').innerHTML=[['Switches',rows.length,''],['Online',count('online'),'online'],['Partial / stale',count('partial')+count('stale'),'partial'],['Poll errors',count('error'),'error']].map(([label,n,cls])=>'<article><span>'+label+'</span><b class="'+cls+'">'+n+'</b></article>').join('');
 $('list').innerHTML=rows.length?table(['Switch','State','Address','Site','Model','NX-OS','Last poll'],rows.map(d=>['<button data-id="'+d.id+'">'+escapeText(d.name)+'</button>','<span class="'+status(d)+'">● '+status(d)+'</span>',d.address,escapeText(d.site),escapeText(d.latest.model),escapeText(d.latest.release),date(d.latest.stamp)])):'<p>'+(devices.length?'No matching switches.':'No switches enrolled. '+(admin?'Add a switch to begin monitoring.':'Ask an administrator to enroll a switch.'))+'</p>';
 if(!rows.some(d=>d.id===selected)){selected='';$('detail').innerHTML=''}
}
async function detail(id){
 selected=id;
 const seq=++generation;
 const d=devices.find(x=>x.id===id);
 const history=await api('devices/'+id+'/history');
 if(seq!==generation||selected!==id||!history)return;
 const v=history[0]||{};
 $('detail').innerHTML='<div class="row"><h2>'+escapeText(d.name)+'</h2>'+(admin?'<button id="poll">Poll now</button>':'')+'</div><p>Serial '+escapeText(v.serial)+' · '+escapeText(v.hostname)+' · '+(d.until_at>Date.now()/1000?'Polling':!d.due?'Queued':'Next poll '+date(d.due))+'</p><div class="panel">'+(v.ports?table(['Port','Description','Link','VLAN','Speed'],v.ports.map(p=>[p.port,p.description,p.state,p.vlan,p.speed].map(escapeText))):'<p>'+escapeText(v.reason||'Interface data unavailable')+'</p>')+'</div><h3>Recent polls</h3><div class="panel">'+table(['Time','Result','Connected / reported','Diagnostic'],history.map(h=>[date(h.stamp),escapeText(h.status),h.ports?h.ports.filter(p=>p.state==='connected').length+' / '+h.ports.length:'—',escapeText(h.reason)]))+'</div>';
 if(admin)$('poll').onclick=async()=>{await api('devices/'+id+'/refresh',{});await sync()};
}
async function sync(){
 const r=await api('inventory');
 if(!r)return;
 $('notice').hidden=true;
 devices=r.devices;
 admin=r.user.role==='admin';
 $('login').hidden=true;
 $('shell').hidden=false;
 $('identity').textContent=r.user.username||r.user.name;
 $('logs').hidden=$('add').hidden=!admin;
 const old=$('site').value;
 $('site').replaceChildren(new Option('All sites',''),...[...new Set(devices.map(d=>d.site))].sort().map(s=>new Option(s,s)));
 $('site').value=old;
 $('updated').textContent='Updated '+new Date().toLocaleTimeString();
 draw();
 if(selected)await detail(selected);
 if(!$('audit').hidden)await logs();
}
async function logs(){
 const entries=await api('audit');
 $('events').innerHTML=table(['Time','Actor','Action','Subject'],entries.map(r=>[date(r.stamp),r.actor,r.action,r.subject].map(escapeText)));
}
function page(audit){
 $('inventory').hidden=audit;
 $('audit').hidden=!audit;
 $('page').textContent=audit?'Audit log':'Inventory';
 $('logs').classList.toggle('active',audit);
 $('fleet').classList.toggle('active',!audit);
 if(audit)logs();
}
$('login').onsubmit=async e=>{e.preventDefault();await api('login',form('login'));$('login').reset();await sync()};
$('logout').onclick=async()=>{await api('logout',{});location.reload()};
$('add').onclick=()=>{document.querySelector('output').textContent='';$('modal').showModal()};
$('cancel').onclick=()=>$('modal').close();
$('modal').onclose=()=>$('enroll').reset();
$('enroll').onsubmit=async e=>{e.preventDefault();const r=await api('devices',form('enroll'));$('modal').close();$('search').value='';$('site').value='';selected=r.id;await sync()};
$('menu').onclick=()=>{const a=document.querySelector('aside');a.hidden=!a.hidden};
$('noc').onclick=()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen();
$('list').onclick=e=>{if(e.target.dataset.id)detail(e.target.dataset.id)};
$('search').oninput=$('site').onchange=draw;
$('fleet').onclick=()=>page(false);
$('logs').onclick=()=>page(true);
document.onkeydown=e=>{if(e.key==='/'&&!$('shell').hidden&&!$('modal').open&&e.target.tagName!=='INPUT'){e.preventDefault();page(false);$('search').focus()}};
page(false);
sync();
setInterval(()=>{if(!$('shell').hidden)sync()},15000);

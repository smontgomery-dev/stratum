'use strict';

// Keep the wizard separate from switch inspection. The API owns all deadlines.
(() => {
  const dialog = $('vpc'), form = $('vpc-form'), next = $('vpc-next'), back = $('vpc-back');
  const a = $('vpc-a'), b = $('vpc-b'), domain = $('vpc-domain'), channel = $('vpc-channel');
  const demo = location.protocol==='file:';
  const final = ['confirmed','rolled_back','cancelled','rejected'];
  const phases = {queued:'Waiting for lab worker',applying:'Checking both switches',pending:'Awaiting confirmation',
    confirming:'Checking vPC health',committing:'Confirming both peers',confirmed:'Confirmed',rolled_back:'Rolled back',
    rejected:'Preflight rejected',cancelled:'Cancelled',reverting:'Waiting for rollback verification',uncertain:'Recovery required'};
  let peers=[], step=0, plan, job, busy=false, generation=0, end=0, recent=[], reading=false;
  const pair = () => [a,b].map(el=>peers.find(p=>p.id===el.value));
  const err = reason=>message('vpc-alert',reason);
  const value = p => escapeText(p);
  const active = r => !final.includes(r.status);
  const localKey = ()=>'stratum.demo.vpc.'+tenant;

  // File previews have no server, polling credentials or device transport.
  function localJobs() {
    const list=JSON.parse(localStorage.getItem(localKey()) || '[]');
    for (const r of list) {
      r.now=Math.floor(now());
      if (r.status==='pending' && r.deadline<=r.now) {
        r.status='rolled_back';
        r.left_state=r.right_state='Restored';
      }
    }
    localStorage.setItem(localKey(),JSON.stringify(list));
    return list;
  }
  function demoPreview(setup) {
    const nodes=pair();
    const items=nodes.map((d,i)=>{
      const interfaces=(i?setup.second:setup.first).map(name=>name.replace(/^Eth1/,'Ethernet1'));
      const lines=['feature lacp','feature vpc','vpc domain '+setup.domain,'  role priority '+(i?2000:1000),
        `  peer-keepalive destination ${nodes[1-i].address} source ${d.address} vrf management`,
        ...interfaces.flatMap(port=>['interface '+port,'  switchport','  switchport mode trunk',
          '  channel-group '+setup.channel+' mode active','  no shutdown']),
        'interface port-channel'+setup.channel,'  switchport','  switchport mode trunk',
        '  spanning-tree port type network','  vpc peer-link','  no shutdown'];
      return {name:d.name,address:d.address,id:d.id,site:d.site,interfaces,lines,model:d.latest.model};
    });
    return {setup,peers:items,warnings:[],lab:false};
  }
  async function request(path,data) {
    if (!demo) return api('vpc'+path,data);
    if (path==='/preview') return demoPreview(data);
    const list=localJobs();
    if (!path) return list;
    const [,id,decision]=path.split('/');
    if (id==='stage') {
      if (list.some(active)) throw Error('A rehearsal is already pending.');
      const t=Math.floor(now());
      list.unshift({id:crypto.randomUUID(),status:'pending',plan,mode:'rehearsal',created:t,
        now:t,deadline:t+60,site:plan.peers[0].site,left_state:'Simulated',right_state:'Simulated'});
      localStorage.setItem(localKey(),JSON.stringify(list.slice(0,10)));
      return list[0];
    }
    const r=list.find(item=>item.id===id);
    if (!r) throw Error('Change unavailable.');
    if (decision && r.status==='pending') {
      r.status=decision==='confirm'?'confirmed':'rolled_back';
      r.left_state=r.right_state=decision==='confirm'?'Rehearsed':'Restored';
      localStorage.setItem(localKey(),JSON.stringify(list));
    }
    return r;
  }

  function diagram(nodes,settings) {
    if (!nodes.every(Boolean)) { $('vpc-map').replaceChildren(); return }
    const peer=(d,i)=>`<div>${icon('switch')}<b>${value(d.name)}</b><span>${value(d.address)}</span>
      <span>Priority ${i?2000:1000}</span></div>`;
    $('vpc-map').innerHTML=peer(nodes[0],0)+`<div class="vpc-path"><span>Keepalive · mgmt0</span>
      <i></i><b>Domain ${value(settings?.domain || domain.value)}</b><i></i>
      <span>Po${value(settings?.channel || channel.value)} · LACP</span></div>`+peer(nodes[1],1);
  }
  function choosePeer() {
    const primary=pair()[0];
    const old=b.value;
    b.replaceChildren(...peers.filter(d=>d.id!==a.value && d.site===primary?.site)
      .map(d=>new Option(d.name+' · '+d.site,d.id)));
    if ([...b.options].some(o=>o.value===old)) b.value=old;
    diagram(pair());
    next.disabled=!b.value;
    $('vpc-note').textContent=!b.value?'Two online Nexus switches with interface data are needed at one site.':
      'Create a new domain. Existing vPC domains require separate review.';
  }
  a.onchange=choosePeer;
  b.onchange=domain.oninput=channel.oninput=()=>diagram(pair());

  function links() {
    const nodes=pair();
    if (!nodes.every(Boolean) || nodes[0].latest.release!==nodes[1].latest.release)
      throw Error('Select two online peers with matching NX-OS releases.');
    const area=$('vpc-interfaces');
    area.replaceChildren();
    for (const d of nodes) {
      const options=d.latest.ports.filter(p=>/^(Eth|Ethernet)\d+\/\d+$/i.test(p.port) &&
        /^(connected|up|notconnect|notconnected|down|disabled|admin-down)$/i.test(p.state))
        .sort((p,q)=>Number(connected(p))-Number(connected(q)) || collator.compare(p.port,q.port));
      if (options.length<2) throw Error(d.name+' needs two available Ethernet ports.');
      const group=document.createElement('div');
      group.innerHTML=`<b>${value(d.name)}</b> · ${value(d.latest.model)}`;
      for (let i=0;i<2;i++) {
        const label=document.createElement('label'), input=document.createElement('select');
        label.textContent='Member '+(i+1);
        input.required=true;
        input.setAttribute('aria-label',d.name+' member '+(i+1));
        input.add(new Option('Select an interface',''));
        for (const p of options) input.add(new Option([p.port,p.speed,linkName(p.state)].filter(Boolean).join(' · '),p.port));
        if (demo) input.selectedIndex=i+1;
        label.append(input);
        group.append(label);
      }
      area.append(group);
    }
    $('vpc-note').textContent='Both members must have matching speeds. The plan uses the management VRF for keepalive.';
    changeStep(1);
  }
  function settings() {
    const ports=Array.from($('vpc-interfaces').querySelectorAll('select'),el=>el.value);
    if (ports[0]===ports[1] || ports[2]===ports[3]) throw Error('Each peer needs two different interfaces.');
    return {primary:a.value,secondary:b.value,domain:Number(domain.value),channel:Number(channel.value),
      first:ports.slice(0,2),second:ports.slice(2)};
  }
  function changeStep(index) {
    step=index;
    for (const [i,id] of ['vpc-pair','vpc-links','vpc-review','vpc-result'].entries()) {
      const area=$(id);
      area.hidden=index!==i;
      for (const el of area.querySelectorAll('select,input')) el.disabled=area.hidden;
      $('vpc-steps').children[i].className=i===index?'current':i<index?'done':'';
    }
    back.hidden=!index;
    back.textContent='Back';
    next.hidden=false;
    next.disabled=false;
    next.textContent=['Continue','Review plan','Start rehearsal','Confirm'][step];
    dialog.scrollTop=0;
  }
  function begin() {
    job=null;
    plan=null;
    err();
    changeStep(0);
    peers=scoped().filter(d=>d.platform==='nxos' && status(d)==='online' && d.latest.ports?.length);
    a.replaceChildren(...peers.map(d=>new Option(d.name+' · '+d.site,d.id)));
    choosePeer();
    historyList();
  }
  function review(data) {
    plan=data;
    changeStep(2);
    diagram(plan.peers,plan.setup);
    $('vpc-check').checked=false;
    $('vpc-check').required=true;
    $('vpc-changes').innerHTML=impact.tabs(`<div class="vpc-risk"><b>High impact</b> · New peer link and trunk on four interfaces.
      ${plan.warnings.map(w=>'<div>'+value(w)+'</div>').join('')}</div>
      <div class="vpc-grid">${plan.peers.map(d=>`<div><strong>${value(d.name)}</strong>
        <pre>− No configured peer link\n+ ${value(d.lines.join('\n+ '))}</pre><small>Rollback · restore the approved baseline on both peers.</small></div>`).join('')}</div>
      ${plan.digest?`<details><summary>Review fingerprint</summary><code>${value(plan.digest)}</code></details>`:''}`,plan.peers.flatMap(p=>p.interfaces.map(port=>({device:p.id,port}))),'change');
    $('vpc-consent').textContent=plan.lab?'I verified both full candidates, backups, recovery access and the lab maintenance window.':
      'I reviewed both peers and the proposed changes.';
    next.textContent=plan.lab?'Apply to lab pair':'Start rehearsal';
    $('vpc-note').textContent=plan.lab?'Lab deployment replaces both running configurations. Each switch starts its own 60-second rollback timer.':
      'Rehearsal only. No switch writes. Confirm the simulated change within 60 seconds or it rolls back.';
  }
  function countdown() {
    if (!dialog.open || !job || job.status!=='pending') return;
    const left=Math.max(0,Math.ceil((end-performance.now())/1000));
    $('vpc-clock').textContent=left+'s';
    next.disabled=busy || left<=(job.mode==='lab'?5:0);
    back.disabled=busy || !left;
  }
  function showJob(data) {
    const changed=job?.id!==data.id || job?.status!==data.status;
    job=data;
    const lab=job.mode==='lab', pending=job.status==='pending';
    const remaining=performance.now()+Math.max(0,job.deadline-job.now)*1000;
    end=changed?remaining:Math.min(end,remaining);
    if (changed) changeStep(3);
    diagram(job.plan.peers,job.plan.setup);
    $('vpc-result').innerHTML=`<div class="vpc-status"><div><h3>${lab?'Lab deployment':'Rehearsal'}</h3>
      <strong>${value(phases[job.status])}</strong></div>${pending?'<b id="vpc-clock"></b>':''}</div>
      <div class="vpc-grid">${job.plan.peers.map((p,i)=>`<div><b>${value(p.name)}</b> · ${value(i?job.right_state:job.left_state)}
        <small>${value(p.interfaces.join(' + '))}</small></div>`).join('')}</div>`;
    const notes={
      pending:lab?'Unconfirmed changes revert on each switch. Confirmation needs time for health checks and closes five seconds early.':
        'This rehearsal rolls back automatically in 60 seconds, even if you close this window.',
      confirmed:lab?'Both peers confirmed. Startup configuration was left untouched.':'Rehearsal confirmed. No switch configuration changed.',
      rolled_back:lab?'Both running configurations match their approved baselines.':'The simulated changes were discarded. No switches were modified.',
      reverting:'Do not retry. Wait for the native timers and independent verification of both baselines.',
      uncertain:'Verify each peer using out-of-band access. The pair stays locked until recovery is verified.',
      rejected:'Lab preflight failed. No replacement was attempted.',
      cancelled:'The worker did not start in time. No changes were applied.'
    };
    $('vpc-note').textContent=notes[job.status]||'Stratum ChangeGuard is checking each peer independently. Keep recovery access available.';
    back.hidden=!pending;
    back.textContent=lab?'Let timers expire':'Roll back now';
    const verify=lab && job.status==='uncertain' && platformAdmin;
    next.hidden=!pending && active(job) && !verify;
    next.textContent=verify?'Recheck baselines':pending?(lab?'Confirm both peers':'Confirm rehearsal'):'New setup';
    historyList();
    countdown();
  }
  function historyList() {
    const area=$('vpc-recent');
    area.hidden=step!==0;
    if (step!==0) return;
    const list=recent.filter(r=>!$('site').value || r.site===$('site').value);
    area.innerHTML=list.length?'<h3>Recent changes</h3>':'';
    for (const r of list.slice(0,5)) {
      const button=document.createElement('button');
      button.type='button';
      button.innerHTML=`<span>${value(r.plan.peers.map(p=>p.name).join(' + '))} · ${value(r.mode)}</span>${phases[r.status]} ${icon('right')}`;
      button.onclick=()=>run(async()=>showJob(await request('/'+r.id)));
      area.append(button);
    }
  }
  async function reload() {
    if ($('vpc-open').hidden || reading || busy) return;
    const org=tenant, id=generation;
    reading=true;
    try {
      const rows=await request('');
      if (!rows || tenant!==org || id!==generation || busy) return;
      recent=rows;
      const count=rows.filter(active).length;
      $('vpc-active').textContent=String(count);
      $('vpc-active').hidden=!count;
      if (dialog.open) {
        const row=job && rows.find(r=>r.id===job.id);
        if (row && step===3) showJob(row);
        else historyList();
      }
    } catch(e) {
      if (dialog.open) err(e.message+' Status unavailable. No confirmation assumed.');
    } finally { reading=false }
  }
  window.reloadVpc=reload;
  async function run(fn) {
    if (busy) return;
    const id=++generation;
    busy=true;
    err();
    back.disabled=next.disabled=true;
    try { await fn() }
    catch(e) { if (id===generation) err(e.message) }
    finally {
      busy=false;
      if (id===generation) {
        next.disabled=step===0 && !b.value;
        back.disabled=false;
        $('vpc-recent').hidden=step!==0;
        countdown();
        if (job) reload();
      }
    }
  }
  form.onsubmit=e=>{
    e.preventDefault();
    run(async()=>{
      if (!step) return links();
      if (step===1) return review(await request('/preview',settings()));
      if (step===2) {
        const staged=await request('/stage',{setup:plan.setup,digest:plan.digest,
          mode:plan.lab?'lab':'rehearsal',reviewed:$('vpc-check').checked});
        // Held for a second administrator (approvals.py); it is started from Approvals.
        if (staged.asked) { window.refreshApprovals?.(); dialog.close(); return navigate('approvals') }
        return showJob(staged);
      }
      if (job.status==='pending') return showJob(await request('/'+job.id+'/confirm',{}));
      if (job.status==='uncertain' && platformAdmin) return showJob(await request('/'+job.id+'/verify',{}));
      if (!active(job)) begin();
    });
  };
  back.onclick=()=>run(async()=>{
    if (step===1) { changeStep(0); choosePeer(); historyList() }
    else if (step===2) { changeStep(1); $('vpc-note').textContent='Review both peer links before proceeding.' }
    else if (job?.status==='pending') showJob(await request('/'+job.id+'/rollback',{}));
  });
  $('vpc-open').onclick=async()=>{
    if (busy) return;
    generation++;
    recent=[];
    begin();
    dialog.showModal();
    await reload();
    const pending=recent.find(r=>active(r) && (!$('site').value || $('site').value===r.site));
    if (pending && dialog.open && step===0) showJob(pending);
  };
  dialog.onclose=()=>{ generation++;job=null; plan=null;recent=[]; $('vpc-changes').replaceChildren() };
  setInterval(countdown,250);
  setInterval(()=>{ if (dialog.open && job && active(job)) reload() },1500);
  if (!$('shell').hidden) reload();
})();

// Only loaded from a local file. The production image excludes this dataset.
(() => {
  if (location.protocol !== 'file:') return;
  const fixtures = [
    ['dc1-spine-01','Central DC','Nexus 9300','online'],
    ['dc1-spine-02','Central DC','Nexus 9300','online'],
    ['dc1-leaf-01','Central DC','Nexus 3172PQ','online'],
    ['dc1-leaf-02','Central DC','Nexus 3172PQ','partial'],
    ['dc1-leaf-03','Central DC','DCS-7050','online','eos'],
    ['dc1-leaf-04','Central DC','DCS-7050','online','eos'],
    ['dc2-core-01','East DC','C9300','online','iosxe'],
    ['dc2-core-02','East DC','C9300','online','iosxe'],
    ['dc2-edge-01','East DC','Nexus 3172PQ','error'],
    ['dc2-edge-02','East DC','WS-C2960','online','ios'],
    ['lab-sw-01','Lab','Nexus 3172PQ','stale'],
    ['lab-sw-02','Lab',null,'online','sonic'],
    ['north-sw-01','North campus','C9300','online','iosxe'],
    ['north-sw-02','North campus','DCS-7050','online','eos']
  ];
  function sample(index, stamp, status) {
    const [hostname,,model,,platform='nxos'] = fixtures[index];
    const campus = platform.startsWith('ios');
    if (status === 'error') return {stamp,status,reason:'Timeout'};
    const ports = status !== 'online' ? null : Array.from({length:48},(_,j) => {
      const connected = (j + index*2) % 7 > 1;
      return {
        port:campus ? 'Gi1/0/'+(j+1) : platform==='sonic' ? 'Ethernet'+(j*4) :
          platform==='eos' ? 'Ethernet'+(j+1) : 'Ethernet1/'+(j+1),
        speed:campus ? '1G' : '10G', vlan:platform==='sonic' ? null : String(100+Math.floor(j/8)),
        state:connected ? 'connected' : 'notconnect',
        description:connected ? 'Server '+(j+1) : ''
      };
    });
    const versions = {iosxe:'17.12',eos:'4.30',ios:'15.2(7)E',sonic:null,
      nxos:model?.endsWith('PQ') ? '9.3(8)' : '10.3(4)'};
    return {stamp,status,model,hostname,serial:platform==='sonic'?null:'SIM-'+(index+1),
      release:versions[platform],ports};
  }
  function history(index, end, count) {
    const state = fixtures[index][3];
    const last = end - (state === 'stale' ? 900 : (index*11+12)%120);
    return Array.from({length:count},(_,n) => {
      const status = state === 'stale' || n > 8 ? 'online' : state;
      return sample(index,last - n*120,status);
    });
  }
  const locations = [
    {name:'Central DC',location:'Main data center'},
    {name:'East DC',location:'East campus'},
    {name:'Lab',location:'Integration lab'}
  ];
  const organizations=[{id:'demo',name:'Demo network'},{id:'north',name:'North campus'}];
  window.previewData = (path,tenant='demo') => {
    const visible = i => (tenant==='north') === (i>=12);
    const end = Math.floor(Date.now()/1000);
    const [route, query] = path.split('?');
    if (route === 'inventory') {
      const devices = fixtures.map(([name,site,,,platform='nxos'],i) => {
        const latest = history(i,end,1)[0];
        return {id:String(i),platform,address:'192.0.2.'+(i%12+1),name,site,latest,due:latest.stamp+120,until_at:0};
      }).filter((_,i)=>visible(i));
      return {user:{role:'viewer',name:'Demo viewer',tenant,organizations},devices,
        sites:tenant==='north'?[{name:'North campus',location:'Campus network'}]:locations};
    }
    if (route === 'activity') {
      const params = new URLSearchParams(query);
      const site = params.get('site');
      const width = Number(params.get('hours'))*150;
      const buckets = Array.from({length:24},(_,i) => {
        const start = end - (24-i)*width;
        const bucket = {start,online:0,partial:0,error:0};
        fixtures.forEach(([,location,,status],idx) => {
          if (!visible(idx) || (site && location !== site)) return;
          for (let time = end - (status === 'stale' ? 900 : (idx*11+12)%120); time >= start; time-=120) {
            if (time >= start+width) continue;
            const recent = end-time < 18*60;
            bucket[recent && status !== 'stale' ? status : 'online']++;
          }
        });
        return bucket;
      });
      return {buckets};
    }
    if (route.startsWith('devices/')) {
      const idx = Number(route.split('/')[1]);
      return visible(idx) ? history(idx,end,20) : [];
    }
    throw Error('This view is unavailable in the demo.');
  };
})();

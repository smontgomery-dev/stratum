// Only loaded from a local file. The production image excludes this dataset.
(() => {
  if (location.protocol !== 'file:') return;
  const fixtures = [
    ['dc1-spine-01','Central DC','Nexus 9300','online'],
    ['dc1-spine-02','Central DC','Nexus 9300','online'],
    ['dc1-leaf-01','Central DC','Nexus 3172PQ','online'],
    ['dc1-leaf-02','Central DC','Nexus 3172PQ','partial'],
    ['dc1-leaf-03','Central DC','Nexus 9300','online'],
    ['dc1-leaf-04','Central DC','Nexus 9300','online'],
    ['dc2-core-01','East DC','Nexus 9300','online'],
    ['dc2-core-02','East DC','Nexus 9300','online'],
    ['dc2-edge-01','East DC','Nexus 3172PQ','error'],
    ['dc2-edge-02','East DC','Nexus 3172PQ','online'],
    ['lab-sw-01','Lab','Nexus 3172PQ','stale'],
    ['lab-sw-02','Lab','Nexus 9300','online']
  ];
  function sample(index, stamp, status) {
    const [hostname,,model] = fixtures[index];
    if (status === 'error') return {stamp,status,reason:'Timeout'};
    const ports = status !== 'online' ? null : Array.from({length:48},(_,j) => {
      const connected = (j + index*2) % 7 > 1;
      return {
        port:'Ethernet1/' + (j+1), speed:'10G', vlan:String(100+Math.floor(j/8)),
        state:connected ? 'connected' : 'notconnect',
        description:connected ? 'Server '+(j+1) : ''
      };
    });
    return {stamp,status,model,hostname,serial:'SIM-'+(index+1),
      release:model.endsWith('PQ') ? '9.3(8)' : '10.3(4)',ports};
  }
  function history(index, end, count) {
    const state = fixtures[index][3];
    const last = end - (state === 'stale' ? 900 : (index*11+12)%120);
    return Array.from({length:count},(_,n) => {
      const status = state === 'stale' || n > 8 ? 'online' : state;
      return sample(index,last - n*120,status);
    });
  }
  window.previewData = path => {
    const end = Math.floor(Date.now()/1000);
    const [route, query] = path.split('?');
    if (route === 'inventory') {
      const devices = fixtures.map(([name,site],i) => {
        const latest = history(i,end,1)[0];
        return {id:String(i),address:'192.0.2.'+(i+1),name,site,latest,due:latest.stamp+120,until_at:0};
      });
      return {user:{role:'viewer',name:'Demo viewer'},devices};
    }
    if (route === 'activity') {
      const params = new URLSearchParams(query);
      const site = params.get('site');
      const width = Number(params.get('hours'))*150;
      const buckets = Array.from({length:24},(_,i) => {
        const start = end - (24-i)*width;
        const bucket = {start,online:0,partial:0,error:0};
        fixtures.forEach(([,location,,status],idx) => {
          if (site && location !== site) return;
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
    if (route.startsWith('devices/')) return history(Number(route.split('/')[1]),end,20);
    throw Error('This view is unavailable in the demo.');
  };
})();

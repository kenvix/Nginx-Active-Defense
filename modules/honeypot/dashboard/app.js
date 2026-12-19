'use strict';
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const nf = new Intl.NumberFormat('zh-CN',{maximumFractionDigits:2});
const num = x => x == null ? '—' : nf.format(x);
const date = t => new Date(t*1000).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
const esc = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const colors = ['mint','blue','violet','gold','red','cyan','pink','lime'].map(name=>'var(--'+name+')');
const labels = ['自定义路径','PHP 路径','敏感文件','管理与调试入口','ThinkPHP 规则','随机诱饵','robots.txt 诱饵','异常协议'];
const icons = [
'M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6',
'M2 12h5l3-8 4 16 3-8h5',
'M20 7H8l3-3M4 17h12l-3 3M4 12a8 8 0 0 1 4-5M20 12a8 8 0 0 1-4 5',
'M3 4h18v6H3ZM3 14h18v6H3ZM7 7h1M7 17h1'];
let data, hours=24, mode='bans', view, page=0, filtered=[], land='', loading=false;
const dot = i => '<i class="dot" style="--color:'+colors[i]+'"></i>';
const empty = text => '<div class="empty">'+text+'</div>';
const statusText = key => data[key]==='off'?'未启用':'暂不可用';
const total = values => values.reduce((a,b)=>a+b,0);
const tag = r => r.flags&2?'手动封禁':r.flags&16?'协议封禁':'自动封禁';
const loc = ip => data.geo[ip]?.name || '—';
const overview = () => view==='overview';
function tip(e,text) {
  const t=$('#tip');
  t.textContent=text;t.hidden=false;
  t.style.left=Math.max(6,Math.min(e.clientX+12,innerWidth-t.offsetWidth-8))+'px';
  t.style.top=Math.max(6,Math.min(e.clientY+12,innerHeight-t.offsetHeight-8))+'px';
}
function hideTip() { $('#tip').hidden=true; }
function trend() {
  const step=hours===1?300:hours===24?3600:21600;
  const n=hours*3600/step, end=Math.floor(data.generated/300)*300;
  const start=end+300-hours*3600;
  const series=Array.from({length:n},(_,i)=>[start+i*step,0,0,0]);
  const rules=Array(8).fill(0);
  for (const [t,...vals] of data.buckets) {
    const bin=series[Math.floor((t-start)/step)];
    if(!bin) continue;
    for(let j=0;j<8;j++){rules[j]+=vals[j];bin[1]+=vals[j];}
    bin[2]+=vals[8];bin[3]+=vals[9];
  }
  return {series,rules};
}
function spark(a,i) {
  if(a.length<2||!a.some(Boolean)) return '';
  const max=Math.max(...a);
  const path=a.map((y,j)=>(j?'L':'M')+(100*j/(a.length-1)).toFixed(1)+' '+(34-30*y/max).toFixed(1)).join('');
  return `<svg class="spark" viewBox="0 0 100 40" aria-hidden="true"><defs><linearGradient id="s${i}" x2="0" y2="1"><stop stop-color="${colors[i]}" stop-opacity=".3"/><stop offset="1" stop-color="${colors[i]}" stop-opacity="0"/></linearGradient></defs><path d="${path}V40H0Z" fill="url(#s${i})"/><path d="${path}" stroke="${colors[i]}" stroke-width="2" fill="none"/></svg>`;
}
function cards(items) {
  $('#cards').innerHTML=items.map(([name,value,desc,arr=[]],i)=>
    `<div class="card" style="--color:${colors[i]}"><div class="label"><span class="icon"><svg viewBox="0 0 24 24"><path d="${icons[i]}"/></svg></span>${name}</div><strong>${num(value)}</strong><small>${desc}</small>${spark(arr,i)}</div>`).join('');
}
function chart(id,series,names) {
  const root=$(id);
  if(!series.length){root.innerHTML=empty('暂无采样数据');return;}
  const width=Math.max(260,root.clientWidth), height=196, left=50, right=15, base=167;
  const x=i=>left+(width-left-right)*i/Math.max(series.length-1,1);
  const max=Math.max(1,...series.flatMap(r=>r.slice(1)));
  const tick=max<4?1:Math.ceil(max/4);
  const y=v=>base-v/(tick*4)*150;
  let svg='';
  for(let i=0;i<=4;i++) {
    const v=tick*i;
    svg+=`<path d="M${left} ${y(v)}H${width-right}" stroke="var(--line)" stroke-dasharray="3 5"/><text x="0" y="${y(v)+4}">${Intl.NumberFormat('en',{notation:'compact'}).format(v)}</text>`;
  }
  const ticks=Math.min(series.length,width<440?3:5);
  for(let j=0;j<ticks;j++) {
    const i=Math.round(j*(series.length-1)/Math.max(1,ticks-1));
    const dt=date(series[i][0]);
    svg+=`<text text-anchor="${!j?'start':j===ticks-1?'end':'middle'}" x="${x(i)}" y="191">${id==='#traffic'&&hours===168?dt.slice(0,5):dt.slice(-8,-3)}</text>`;
  }
  names.forEach((name,j)=>{
    let path='',fill='',start=null,end;
    const finish=()=>{if(start!=null)fill+='L'+end+' '+base+'H'+start+'Z';start=null;};
    series.forEach((r,i)=>{
      if(r[j+1]==null){finish();return;}
      const seg=(start==null?'M':'L')+x(i)+' '+y(r[j+1]);
      if(start==null)start=x(i);
      path+=seg;fill+=seg;end=x(i);
      if(series.length===1)svg+=`<circle cx="${x(i)}" cy="${y(r[j+1])}" r="3" fill="${colors[j]}"/>`;
    });
    finish();
    const gid=id.slice(1)+j;
    svg+=`<defs><linearGradient id="${gid}" x2="0" y2="1"><stop stop-color="${colors[j]}" stop-opacity=".24"/><stop offset="1" stop-color="${colors[j]}" stop-opacity="0"/></linearGradient></defs><path d="${fill}" fill="url(#${gid})"/><path d="${path}" fill="none" stroke="${colors[j]}" stroke-width="2.2" stroke-linejoin="round"/>`;
  });
  root.innerHTML='<div class="legend">'+names.map((s,i)=>'<span>'+dot(i)+s+'</span>').join('')+'</div>'+
    `<svg class="chart" viewBox="0 0 ${width} ${height}" font-size="11" fill="var(--muted)">${svg}</svg>`;
  const node=root.querySelector('svg');
  node.onpointermove=e=>{
    const n=Math.round((e.clientX-node.getBoundingClientRect().left-left)/(width-left-right)*(series.length-1));
    const r=series[Math.min(series.length-1,Math.max(n,0))];
    tip(e,[date(r[0]),...names.map((s,i)=>s+'   '+num(r[i+1]))].join('\n'));
  };
  node.onpointerleave=hideTip;
}
function donut(rules) {
  const sum=total(rules);
  let offset=0;
  const segments=rules.map((v,i)=>{
    if(!v)return '';
    const size=v/sum*100;
    const part=`<circle cx="60" cy="60" r="51" fill="none" stroke="${colors[i]}" stroke-width="12" pathLength="100" stroke-dasharray="${Math.max(.1,size-(size===100?0:.7))} 100" stroke-dashoffset="${-offset}"/>`;
    offset+=size;return part;
  }).join('');
  $('#donut').innerHTML=`<svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="51" fill="none" stroke="var(--track)" stroke-width="12"/>${segments}</svg><div><strong>${data.metrics==='ok'?num(sum):'—'}</strong><small>规则命中</small></div>`;
  $('#rules').innerHTML=rules.map((v,i)=>[i,v]).filter(r=>r[1]).sort((a,b)=>b[1]-a[1]).map(([i,v])=>
    `<div class="row"><span>${dot(i)}${labels[i]}</span><b>${num(v)}</b><small>${(100*v/sum).toFixed(1)}%</small></div>`).join('')||empty(data.metrics==='ok'?'所选时段暂无命中':'规则统计'+statusText('metrics'));
}
function mapControls(svg) {
  const box=svg.viewBox.baseVal;
  const width=box.width,height=box.height;
  const pointers=new Map();
  let zoom=1;
  const controls=document.createElement('div');
  controls.className='map-controls';
  controls.innerHTML='<button aria-label="放大地图">+</button><button aria-label="缩小地图">−</button><button>复位</button>';
  svg.after(controls);
  const [plus,minus,reset]=controls.children;
  const clamp=(v,max)=>Math.max(0,Math.min(max,v));
  function move(scale,x,y) {
    zoom=scale;
    const w=width/zoom,h=height/zoom;
    svg.setAttribute('viewBox',[clamp(x,width-w),clamp(y,height-h),w,h].join(' '));
    svg.style.setProperty('--marker-scale',1/zoom);
    svg.classList.toggle('movable',zoom>1);
    plus.disabled=zoom>=16;
    minus.disabled=reset.disabled=zoom===1;
    hideTip();
  }
  function adjust(factor,from={x:.5,y:.5},to=from) {
    const scale=Math.min(16,Math.max(1,zoom*factor));
    move(scale,box.x+box.width*from.x-width*to.x/scale,
      box.y+box.height*from.y-height*to.y/scale);
  }
  function point(e) {
    const rect=svg.getBoundingClientRect();
    return {x:(e.clientX-rect.left)/rect.width,y:(e.clientY-rect.top)/rect.height};
  }
  const origin=()=>move(1,0,0);
  plus.onclick=()=>adjust(2);
  minus.onclick=()=>adjust(.5);
  reset.onclick=origin;
  svg.ondblclick=e=>adjust(e.shiftKey ? .5 : 2,point(e));
  svg.addEventListener('wheel',e=>{
    if(!e.deltaY)return;
    e.preventDefault();
    const units=e.deltaMode===1?16:e.deltaMode===2?400:1;
    adjust(2**(-Math.sign(e.deltaY)*Math.min(1,Math.abs(e.deltaY)*units/350)),point(e));
  },{passive:false});
  svg.onkeydown=e=>{
    const step=box.width/10;
    const actions={'+':plus.onclick,'=':plus.onclick,'-':minus.onclick,Home:origin,
      ArrowLeft:()=>move(zoom,box.x-step,box.y),ArrowRight:()=>move(zoom,box.x+step,box.y),
      ArrowUp:()=>move(zoom,box.x,box.y-step),ArrowDown:()=>move(zoom,box.x,box.y+step)};
    if(Object.hasOwn(actions,e.key)){e.preventDefault();actions[e.key]();}
  };
  function gesture() {
    const [a,b]=pointers.values();
    if(!b)return {center:a,distance:1};
    return {center:{x:(a.x+b.x)/2,y:(a.y+b.y)/2},
      distance:Math.max(1,Math.hypot((a.x-b.x)*width,(a.y-b.y)*height))};
  }
  svg.onpointerdown=e=>{
    if(e.button!==0||pointers.size>=2)return;
    pointers.set(e.pointerId,point(e));
    svg.setPointerCapture(e.pointerId);
    svg.classList.add('dragging');
    hideTip();
  };
  svg.onpointermove=e=>{
    if(!pointers.has(e.pointerId)){
      const p=e.target.closest('[data-tip]');
      if(p&&!pointers.size)tip(e,p.dataset.tip);else hideTip();
      return;
    }
    const before=gesture();
    pointers.set(e.pointerId,point(e));
    const after=gesture();
    adjust(after.distance/before.distance,before.center,after.center);
  };
  svg.onpointerup=svg.onpointercancel=svg.onlostpointercapture=e=>{
    pointers.delete(e.pointerId);
    if(!pointers.size)svg.classList.remove('dragging');
  };
  svg.onpointerleave=hideTip;
  origin();
  return origin;
}
mapControls($('#world'));
const resetLocation=mapControls($('#location svg'));
function map() {
  const rows=mode==='bans'?data.recent:(data.tcp?.rows||[]);
  const points=new Map();
  let count=0;
  for(const r of rows) {
    const g=data.geo[r.ip];
    if(!g||!Number.isFinite(g.lon)||!Number.isFinite(g.lat))continue;
    const key=g.lon+','+g.lat;
    if(!points.has(key))points.set(key,{...g,n:0});
    points.get(key).n++;count++;
  }
  let grid='';
  for(let x=0;x<900;x+=75)grid+='M'+x+' 0V385';
  for(let y=0;y<385;y+=75)grid+='M0 '+y+'H900';
  const list=[...points.values()].sort((a,b)=>b.n-a.n);
  const markers=list.slice().reverse().map(({lon,lat,name,n})=>{
    const r=3+Math.min(9,Math.log2(n)*2);
    return `<g transform="translate(${450+lon*2.5},${215-lat*2.5})" data-tip="${esc(name)} · ${n}"><g class="marker"><circle r="${r*2.7}" fill="var(--mint)" opacity=".14"/><circle r="${r*1.65}" stroke="var(--mint)" stroke-opacity=".55" fill="none"/><circle r="${r}" fill="var(--mint)"/></g></g>`;
  }).join('');
  $('#world').innerHTML=`<path class="graticule" d="${grid}"/><path class="land" fill-rule="evenodd" d="${land}"/>${markers}`;
  $('#mapnote').textContent=data.geoip!=='ok'?'GeoIP '+statusText('geoip'):mode==='connections'&&!data.tcp?'连接采集'+statusText('connections'):'已定位 '+count+' / '+rows.length+' 条记录';
  $('#places').innerHTML=list.slice(0,3).map((p,i)=>`<span title="${esc(p.name)}"><b>0${i+1}</b>${esc(p.name.split(' · ').pop()||'未知')}<em>${p.n}</em></span>`).join('')||'<small>暂无可定位的地址</small>';
}
function states(id,n) {
  if(!n){$(id).innerHTML=empty('Nginx 状态'+statusText('status'));return;}
  const counts=[n.reading,n.writing,n.waiting];
  $(id).innerHTML='<strong class="big">'+num(n.active)+'</strong><small>活跃连接</small><div class="meter">'+counts.map((v,i)=>`<div style="width:${100*v/Math.max(n.active,1)}%;background:${colors[i]}"></div>`).join('')+'</div>'+
    ['读取请求头','处理与发送响应','等待新请求'].map((s,i)=>`<div class="row"><span>${dot(i)}${s}</span><b>${num(counts[i])}</b><small>${(100*counts[i]/Math.max(n.active,1)).toFixed(1)}%</small></div>`).join('');
}
let session=null, busy=false;
const management=()=>session?.admin && (view==='bans'||view==='connections');
function feedback(message,error=false){
  const target=$('#manage').open?$('#action-result'):$('#notice');
  target.classList.toggle('error',error);
  target.textContent=message;
  if(target.id==='notice'){
    clearTimeout(feedback.timer);
    feedback.timer=setTimeout(()=>target.textContent='',5000);
  }
}
async function control(action,connection=null){
  if(!management()||busy)return;
  const ip=$('#target-ip').value.trim();
  const params={action};
  if(connection)params.id=connection.id;
  else if(action==='unban-all')params.confirm='UNBAN ALL';
  else if(ip)params.ip=ip;
  else {feedback('请输入 IP 地址',true);$('#target-ip').focus();return;}
  if(action==='ban'||action==='allow')params.seconds=Number($('#duration').value);
  const execute=async()=>{
    busy=true;
    $$('#manage [data-action],#target-ip').forEach(b=>b.disabled=true);
    feedback('正在处理…');
    try{
      const response=await fetch('/api/control',{method:'POST',cache:'no-store',
        headers:{'Content-Type':'application/json','X-HP-CSRF':session.csrf},
        body:JSON.stringify(params),signal:AbortSignal.timeout(25000)});
      const result=await response.json();
      if(!response.ok||!result.ok){feedback(result.error||'请求失败',true);return;}
      const state=result.flags&4?'白名单':result.flags?tag(result):'无有效记录';
      feedback(connection?'已关闭连接 '+connection.ip+' · '+connection.remote:action==='unban-all'?'已解除 '+num(result.removed)+' 条封禁，保留白名单':result.ip+' · '+state);
      if(action!=='check')setTimeout(refresh,1200);
    }catch{feedback('未收到操作结果，请重新查询地址状态',true);}
    finally{busy=false;$$('#manage [data-action],#target-ip').forEach(b=>b.disabled=false);}
  };
  if(action==='check')return execute();
  const all=action==='unban-all';
  const label={close:'关闭 TCP 连接',ban:'封禁',allow:'加入白名单',unban:'移除地址记录','unban-all':'解除全部封禁'}[action];
  $('#question').textContent=label;
  const duration=params.seconds===undefined?'':' · '+$('#duration').selectedOptions[0].text;
  $('#details').textContent=all?'将解除本实例所有自动和手动封禁，保留白名单。':
    ip+duration+'。'+(action==='unban'?'这会移除该地址的封禁或白名单记录。':'这会替换该地址的现有记录。')+
    (view==='connections'?'TCP 对端可能是共享网关，操作不会断开现有连接。':'');
  if(connection)$('#details').textContent='对端 '+connection.ip+'（端口 '+connection.remote+'） → 本机 '+connection.local+'（端口 '+connection.port+'）。此连接上的请求会中断，客户端仍可重新连接。';
  $('#confirm').onclick=()=>{$('#confirm-action').close();execute();};
  $('#confirm-action').showModal();
};
$('#cancel').onclick=()=>$('#confirm-action').close();
function openManage(ip=''){
  if(busy||!management())return;
  $('#target-ip').value=ip;
  $('#duration').value='3600';
  $('#manage').showModal();
  feedback('');
  if(ip)control('check');else $('#target-ip').focus();
}
for(const dialog of $$('dialog')){
  dialog.querySelector('.dismiss').onclick=()=>dialog.close();
  const outside=e=>{
    const r=dialog.getBoundingClientRect();
    return e.target===dialog&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom);
  };
  let backdrop=false;
  dialog.onpointerdown=e=>{backdrop=outside(e);};
  dialog.onclick=e=>{if(backdrop&&outside(e))dialog.close();backdrop=false;};
}
$('#new-ip').onclick=()=>openManage();
$('#clear-bans').onclick=()=>control('unban-all');
$('#target-ip').oninput=()=>feedback('');
$$('#manage [data-action]').forEach(b=>b.onclick=()=>control(b.dataset.action));
$('#target-ip').onkeydown=e=>{if(e.key==='Enter')control('check');};
const pageSize=$('#page-size'), jump=$('#jump');
try{
  const saved=localStorage.getItem('honeypot.pageSize');
  if([...pageSize.options].some(o=>o.value===saved))pageSize.value=saved;
}catch{}
function pagination(size){
  const count=filtered.length, pages=Math.max(1,Math.ceil(count/size));
  $('#amount').textContent=(count?page*size+1:0)+'–'+Math.min((page+1)*size,count)+' / '+count+' 条 · 共 '+pages+' 页';
  $('#prev').disabled=!page;
  $('#next').disabled=page+1>=pages;
  jump.max=pages;
  if(document.activeElement!==jump)jump.value=page+1;
  jump.disabled=$('#go').disabled=pages<=1;
  let html='',skip=false;
  for(let i=0;i<pages;i++){
    if(pages>7&&i!==0&&i!==pages-1&&Math.abs(i-page)>1){
      if(!skip)html+='<span>…</span>';
      skip=true;
      continue;
    }
    skip=false;
    html+='<button data-page="'+i+'"'+(page===i?' aria-current="page"':'')+'>'+(i+1)+'</button>';
  }
  const numbers=$('#numbers');
  if(numbers.innerHTML!==html)numbers.innerHTML=html;
}
const sorts=new Map();
const collator=new Intl.Collator('zh-CN',{numeric:true});
function ipKey(ip){
  if(!ip.includes(':'))return '4'+ip.split('.').map(n=>n.padStart(3,'0')).join('');
  const [left,right='']=ip.split('::');
  const a=left?left.split(':'):[], b=right?right.split(':'):[];
  return '6'+[...a,...Array(8-a.length-b.length).fill('0'),...b].map(n=>n.padStart(4,'0')).join('');
}
function records() {
  const tcp=view==='connections', short=overview(), size=short?6:Number(pageSize.value);
  const rows=tcp?data.tcp?.rows||[]:data.recent;
  $('#listtitle').textContent=tcp?'已建立的 TCP 连接':short?'最近活跃的封禁地址':'有效封禁 · 最近 200 条';
  $('#all').hidden=!short;
  $('#new-ip').hidden=!management();
  $('#clear-bans').hidden=tcp||!management();
  $('.tools').hidden=short;
  const names=tcp?['TCP 对端','地区','对端端口','本地端口','发送队列 / B','接收队列 / B']:['IP 地址','地区','封禁类型','最近活动','到期时间'];
  const query=short?'':$('#search').value.trim().toLowerCase();
  const filter=short?'':$('#filter').value;
  const sort=sorts.get(view);
  const matching=rows.filter(r=>(r.ip+' '+loc(r.ip)).toLowerCase().includes(query)&&(!filter||filter===(tcp?String(r.port):tag(r))));
  if(sort){
    const keys=tcp?[r=>ipKey(r.ip),r=>loc(r.ip),r=>r.remote,r=>r.port,r=>r.tx,r=>r.rx]:
      [r=>ipKey(r.ip),r=>loc(r.ip),tag,r=>r.touched,r=>r.expires||Infinity];
    const key=keys[sort.index];
    matching.sort((a,b)=>{
      const x=key(a),y=key(b);
      if(x===y)return 0;
      if(x==='—'||y==='—')return x==='—'?1:-1;
      return sort.dir*(sort.index===1||(!tcp&&sort.index===2)?collator.compare(x,y):x<y?-1:1);
    });
  }
  filtered=matching
    .map(r=>tcp?Object.assign([r.ip,loc(r.ip),r.remote,r.port,r.tx,r.rx],{id:r.id}):[r.ip,loc(r.ip),tag(r),date(r.touched),r.expires?date(r.expires):'永久']);
  page=Math.max(0,Math.min(page,Math.ceil(filtered.length/size)-1));
  const headers=names.map((n,i)=>{
    const dir=sort?.index===i?sort.dir:0;
    return '<th aria-sort="'+(dir===1?'ascending':dir?'descending':'none')+'"><button data-sort="'+i+'">'+n+'<span aria-hidden="true">'+(dir===1?' ↑':dir?' ↓':' ↕')+'</span></button></th>';
  });
  if(management()){headers.push('<th>操作</th>');names.push('操作');}
  const head='<tr>'+headers.join('')+'</tr>';
  if($('thead').innerHTML!==head)$('thead').innerHTML=head;
  $('tbody').innerHTML=filtered.slice(page*size,(page+1)*size).map(row=>'<tr>'+row.map((v,i)=>{
    if(i===0&&data.geo[v])return '<td><button class="address">'+esc(v)+'</button></td>';
    return '<td>'+(!tcp&&i===2?dot(tagIndex(v)):'')+esc(v)+'</td>';
  }).join('')+(management()?'<td><button data-ip="'+esc(row[0])+'">管理 IP</button>'+
    (tcp&&session.close?'<button class="danger" data-close="'+esc(row.id)+'">关闭连接</button>':'')+'</td>':'')+'</tr>').join('')||
    '<tr><td class="empty" colspan="'+names.length+'">'+(tcp&&!data.tcp?'连接采集'+statusText('connections'):!tcp&&!data.counts?'封禁数据不可用':'暂无匹配记录')+'</td></tr>';
  $('.pager').hidden=short;
  if(!short)pagination(size);
  $('#export').disabled=!filtered.length;
}
const types=['自动封禁','手动封禁','协议封禁'];
const tagIndex=s=>types.indexOf(s);
$('thead').onclick=e=>{
  const button=e.target.closest('[data-sort]');
  if(!button)return;
  const index=Number(button.dataset.sort),last=sorts.get(view);
  sorts.set(view,{index,dir:last?.index===index?-last.dir:1});
  page=0;records();
  $('thead button[data-sort="'+index+'"]').focus({preventScroll:true});
};
$('tbody').onclick=e=>{
  if(e.target.matches('[data-close]')&&management()){
    const conn=data.tcp?.rows.find(r=>r.id===e.target.dataset.close);
    if(conn)control('close',conn);
    return;
  }
  if(e.target.matches('[data-ip]')&&management()){
    openManage(e.target.dataset.ip);
    return;
  }
  if(!e.target.matches('.address'))return;
  const ip=e.target.textContent,g=data.geo[ip];
  $('#address').textContent=ip;
  $('#region').textContent=g.name||'地区未知';
  const svg=$('#location svg');
  const located=Number.isFinite(g.lon)&&Number.isFinite(g.lat);
  svg.toggleAttribute('hidden',!located);
  svg.parentElement.hidden=!located;
  resetLocation();
  svg.replaceChildren();
  if(located)svg.innerHTML=`<path class="land" fill-rule="evenodd" d="${land}"/><g transform="translate(${450+g.lon*2.5},${215-g.lat*2.5})"><g class="marker"><circle r="20" fill="var(--mint)" opacity=".26"/><circle r="8" fill="var(--mint)"/></g></g>`;
  $('#location').showModal();
};
$('#close').onclick=()=>$('#location').close();
let pauseUntil=0;
function updatePause(){
  const remaining=Math.max(0,pauseUntil-Math.floor(Date.now()/1000));
  $('#pause').hidden=!session?.pause;
  $('#pause').textContent=remaining?'恢复拦截':'暂停拦截';
  $('#pause-status').hidden=!remaining;
  if(remaining)$('#pause-status').textContent='全站 IP 拦截已暂停 · '+Math.floor(remaining/60)+' 分 '+remaining%60+' 秒后自动恢复';
}
$('#pause').onclick=()=>{
  const resume=pauseUntil>Date.now()/1000;
  $('#pause-title').textContent=resume?'恢复拦截':'暂停拦截';
  $('#pause-description').textContent=resume?'立即恢复所有站点的 IP 拦截和自动封禁。':'暂停此实例所有站点的 IP 拦截与自动封禁。保留已有记录，到期自动恢复。';
  $('#pause-duration').hidden=resume;
  $('#pause-submit').textContent=resume?'立即恢复':'确认暂停';
  $('#pause-submit').onclick=async()=>{
    const params=resume?{action:'resume'}:{action:'pause',seconds:Number($('#pause-duration').value)};
    $('#pause-submit').disabled=true;
    try{
      const response=await fetch('/api/control',{method:'POST',headers:{'Content-Type':'application/json','X-HP-CSRF':session.csrf},body:JSON.stringify(params),signal:AbortSignal.timeout(8000)});
      const result=await response.json();
      if(!result.ok)throw Error(result.error);
      pauseUntil=result.pause_until;
      updatePause();
      feedback(resume?'拦截已恢复':'拦截已暂停');
    }catch{feedback('操作未确认，请刷新后检查状态',true);}
    finally{$('#pause-submit').disabled=false;$('#pause-dialog').close();}
  };
  $('#pause-dialog').showModal();
};
setInterval(updatePause,1000);
function render() {
  if(!data)return;
  const n=data.nginx,c=data.counts,history=data.history;
  const active=history.map(([,r])=>r?.active??null);
  const rates=history.map(([t,r],i)=>{
    const prev=history[i-1];
    return [t,!r||!prev?.[1]||t<=prev[0]||r.requests<prev[1].requests?null:(r.requests-prev[1].requests)/(t-prev[0])];
  });
  const rate=rates.at(-1)?.[1];
  const stale=Date.now()/1000-data.generated>45;
  $('#stamp').textContent=(stale?'数据已过期':'更新于')+' '+date(data.generated)+' · 每 10 秒刷新';
  $('#stamp').style.setProperty('--color',stale?colors[3]:colors[0]);
  const missing=Object.entries({database:'封禁数据库',metrics:'规则统计',status:'Nginx 状态',geoip:'GeoIP',connections:'连接采集'}).filter(([k])=>data[k]==='error').map(([,s])=>s);
  $('#warning').hidden=!missing.length;
  $('#warning').textContent=missing.join('、')+' 暂不可用';
  if(overview()){
    const {series,rules}=trend(), ok=data.metrics==='ok';
    const period=hours===168?'7 天':hours+' 小时';
    cards([['有效封禁',c?c.auto+c.protocol+c.manual:null,'当前 IP 数'],
      ['规则命中',ok?total(rules):null,'近 '+period,ok?series.map(r=>r[1]):[]],
      ['重复拦截',ok?total(series.map(r=>r[2])):null,'近 '+period,ok?series.map(r=>r[2]):[]],
      ['活跃连接',n?.active,'Nginx',active.slice(-36)]]);
    $('#rule-period').textContent='近 '+period;
    $('#interval').textContent=hours===1?'每 5 分钟':hours===24?'每小时':'每 6 小时';
    donut(rules);map();states('#active',n);
    chart('#traffic',ok?series:[],['规则命中','重复拦截','仅观察']);
  }else if(view==='nginx'){
    cards([['活跃连接',n?.active,'当前',active.slice(-36)],['请求速率',rate,'次 / 秒',rates.slice(-36).map(r=>r[1])],
      ['累计请求',n?.requests,'HTTP 请求'],['已接受连接',n?.accepts,'累计连接']]);
    chart('#rps',rates,['每秒请求']);states('#states',n);
    chart('#concurrency',history.map(([t,v])=>[t,v?.active,v?.waiting]),['活跃连接','等待连接']);
    $('#totals').innerHTML=['接受连接','已处理连接','未处理连接','HTTP 请求','每条已处理连接的平均请求数'].map((s,i)=>
      '<div class="row"><span>'+s+'</span><b>'+num(n?[n.accepts,n.handled,n.accepts-n.handled,n.requests,n.handled?n.requests/n.handled:null][i]:null)+'</b></div>').join('');
  }else if(view==='connections'){
    const rows=data.tcp?.rows||[];
    cards([['活跃连接',n?.active,'Nginx',active.slice(-36)],['已建立 TCP',data.tcp?.total,'指定监听端口'],['不同对端',data.tcp?new Set(rows.map(r=>r.ip)).size:null,'明细样本'],['已列出连接',data.tcp?rows.length:null,'最多 200 条']]);
    const selected=$('#filter').value;
    $('#filter').innerHTML='<option value="">全部端口</option>'+[...new Set(rows.map(r=>r.port))].map(p=>'<option>'+p+'</option>').join('');
    $('#filter').value=selected;
  }else{
    cards([['自动封禁',c?.auto,'规则触发'],['协议封禁',c?.protocol,'异常协议'],['手动封禁',c?.manual,'人工设置'],['白名单',c?.white,'已放行']]);
  }
  if(view!=='nginx')records();
}
function route(){
  const links=$$('nav a');
  const current=links.find(a=>a.hash===location.hash)||links[0];
  view=current.hash.slice(1);
  links.forEach(a=>a.classList.toggle('current',a===current));
  $('#title').textContent=current.textContent;
  document.title='HoneyPot · '+current.textContent;
  $('#ranges').hidden=$('#overview').hidden=!overview();
  $('#nginx').hidden=view!=='nginx';
  $('#records').hidden=view==='nginx';
  $('#manage').close();
  $('#confirm-action').close();
  feedback('');
  $('#filter').innerHTML='<option value="">全部类型</option>'+types.map(t=>'<option>'+t+'</option>').join('');
  $('#search').value='';page=0;hideTip();render();scrollTo(0,0);
}
async function refresh(){
  if(loading)return;
  loading=$('#refresh').disabled=true;
  try {
    const r=await fetch('/api/snapshot',{cache:'no-store',signal:AbortSignal.timeout(8000)});
    if(!r.ok)throw Error(r.status);
    data=await r.json();pauseUntil=data.pause_until||0;updatePause();render();
  }catch{
    $('#stamp').textContent='刷新失败'+(data?' · 上次更新 '+date(data.generated):'');
    $('#stamp').style.setProperty('--color',colors[4]);
  }finally{loading=$('#refresh').disabled=false;}
}
for(const id of ['#ranges','#mapmode']){
  $(id).onclick=e=>{
    const target=e.target.closest('button');if(!target)return;
    $$(id+' button').forEach(b=>b.classList.toggle('selected',b===target));
    if(id==='#ranges')hours=Number(target.dataset.hours);else mode=target.dataset.mode;
    render();
  };
}
$('#refresh').onclick=refresh;
function goPage(index){
  page=index;
  records();
  jump.value=page+1;
  if($('#records').getBoundingClientRect().top<0)$('#records').scrollIntoView({block:'start'});
}
$('#prev').onclick=()=>goPage(page-1);
$('#next').onclick=()=>goPage(page+1);
$('#numbers').onclick=e=>{if(e.target.matches('button'))goPage(Number(e.target.dataset.page));};
$('#go').onclick=()=>goPage(Number.isInteger(jump.valueAsNumber)?jump.valueAsNumber-1:page);
jump.onkeydown=e=>{if(e.key==='Enter')$('#go').click();};
jump.onfocus=()=>jump.select();
pageSize.onchange=()=>{
  try{localStorage.setItem('honeypot.pageSize',pageSize.value);}catch{}
  goPage(0);
};
$('#search').oninput=$('#filter').onchange=()=>{page=0;records();};
$('#export').onclick=()=>{
  const csv=[$$('th button').map(t=>t.firstChild.textContent),...filtered].map(row=>row.map(value=>{
    const s=String(value).replace(/"/g,'""');
    return '"'+(/^[=+@-]/.test(s)?"'":"")+s+'"';
  }).join(',')).join('\r\n');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob(['\ufeff'+csv],{type:'text/csv;charset=utf-8'}));
  a.download='honeypot-'+view+'.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
fetch('/land.json').then(r=>r.json()).then(rings=>{
  land=rings.map(r=>r.map(([x,y],i)=>(i?'L':'M')+(450+x*2.5).toFixed(1)+' '+(215-y*2.5).toFixed(1)).join('')+'Z').join('');
  if(data&&overview())map();
}).catch(()=>{$('#mapnote').textContent='地图加载失败';});
window.onhashchange=route;
let timer;
window.onresize=()=>{clearTimeout(timer);timer=setTimeout(render,150);};
document.onvisibilitychange=()=>{if(!document.hidden)refresh();};
fetch('/api/session',{cache:'no-store'}).then(r=>r.json()).then(info=>{
  session=info;
  updatePause();
  if(info.admin){
    $('.secure').append(' · 管理员');
    if(data)render();
  }
}).catch(()=>{});
route();refresh();setInterval(()=>{if(!document.hidden)refresh();},10000);

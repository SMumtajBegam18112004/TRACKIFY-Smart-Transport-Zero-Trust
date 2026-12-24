const state = { token: localStorage.getItem('trackify-token'), user: JSON.parse(localStorage.getItem('trackify-user') || 'null'), shipments: [], drivers: [], vehicles: [] };
const $ = (id) => document.getElementById(id);
const loginScreen = $('loginScreen');
const appShell = $('appShell');
const toast = $('toast');
const views = document.querySelectorAll('.view');
const navButtons = document.querySelectorAll('[data-view]');
const themeToggle = $('themeToggle');
const body = document.body;

const demoCredentials = {
  customer: ['customer@trackify.in','customer123'], warehouse: ['warehouse@trackify.in','warehouse123'], fleet: ['fleet@trackify.in','fleet123'], driver: ['driver@trackify.in','driver123'], admin: ['admin@trackify.in','admin123']
};

function showToast(message, danger=false){ toast.textContent=message; toast.style.background=danger?'#ef6565':''; toast.style.color=danger?'#fff':''; toast.classList.add('show'); clearTimeout(showToast.timer); showToast.timer=setTimeout(()=>{toast.classList.remove('show');toast.style.background='';toast.style.color='';},2600); }
function fmtDate(value){ if(!value) return '—'; return new Date(value).toLocaleString('en-IN',{dateStyle:'medium',timeStyle:'short'}); }
function fmtMoney(value){ return new Intl.NumberFormat('en-IN',{style:'currency',currency:'INR',maximumFractionDigits:0}).format(value||0); }
function esc(value){ return String(value ?? '').replace(/[&<>'"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c])); }
async function api(path, options={}){ const headers={'Content-Type':'application/json',...(options.headers||{})}; if(state.token) headers.Authorization=`Bearer ${state.token}`; const response=await fetch(path,{...options,headers}); const data=await response.json().catch(()=>({})); const detail=typeof data.detail==='object'?data.detail:(data.detail||'Request failed'); if(response.status===401){ logout(); throw new Error(typeof detail==='string'?detail:'Session expired'); } if(!response.ok){ const error=new Error(typeof detail==='string'?detail:(detail.reason||'Request blocked')); error.detail=detail; throw error; } return data; }
function applyTheme(theme){ body.dataset.theme=theme; const dark=theme==='dark'; const heroSrc=dark?'/static/assets/black-truck.png':'/static/assets/yellow-truck.png'; $('heroTruck').src=heroSrc; $('heroTruck')?.closest('.hero-card')?.style.setProperty('--hero-image',`url("${heroSrc}")`); $('loginTruck').src=heroSrc; themeToggle.textContent=dark?'☀':'☾'; localStorage.setItem('trackify-theme',theme); }
function showView(name){ views.forEach(v=>v.classList.toggle('active',v.id===`view-${name}`)); document.querySelectorAll('.side-link,.topnav button').forEach(b=>b.classList.toggle('active',b.dataset.view===name)); const securityViews=['security','ai','incidents','soc']; if(securityViews.includes(name)){ $('zeroTrustGroup')?.classList.remove('collapsed'); $('zeroTrustToggle')?.setAttribute('aria-expanded','true'); $('zeroTrustToggle')?.classList.add('active'); } else { $('zeroTrustToggle')?.classList.remove('active'); } window.scrollTo({top:0,behavior:'smooth'}); if(name==='shipments') loadShipments(); if(name==='fleet') loadFleet(); if(name==='notifications') loadNotifications(); if(name==='security') loadSecurity(); if(name==='ai') loadML(); if(name==='incidents'){ loadIncidents(); markAlertsSeen(); } if(name==='soc'){ loadSoc(); markAlertsSeen(); } }
function setUser(){ $('userName').textContent=state.user?.role==='admin'?'Moon':(state.user?.name||'User'); $('userRole').textContent=state.user?.role||''; $('settingsRole').textContent=state.user?.role||''; body.classList.toggle('admin-role',state.user?.role==='admin'); }
function enterApp(){ loginScreen.classList.add('hidden'); appShell.classList.remove('hidden'); setUser(); Promise.all([loadSummary(),loadRecent(),loadFleet()]).catch(e=>showToast(e.message,true)); updateAlertDot(); }
function logout(){ state.token=null;state.user=null;localStorage.removeItem('trackify-token');localStorage.removeItem('trackify-user');body.classList.remove('admin-role');appShell.classList.add('hidden');loginScreen.classList.remove('hidden'); }

$('loginForm').addEventListener('submit',async e=>{ e.preventDefault(); $('loginMessage').textContent=''; try{ const result=await api('/api/login',{method:'POST',body:JSON.stringify({email:$('loginEmail').value,password:$('loginPassword').value})}); state.token=result.token;state.user=result.user;localStorage.setItem('trackify-token',state.token);localStorage.setItem('trackify-user',JSON.stringify(state.user));enterApp(); }catch(err){ $('loginMessage').textContent=err.message; } });
document.querySelectorAll('[data-demo]').forEach(b=>b.addEventListener('click',()=>{ const [email,password]=demoCredentials[b.dataset.demo];$('loginEmail').value=email;$('loginPassword').value=password; }));
$('logoutButton').addEventListener('click',logout); themeToggle.addEventListener('click',()=>applyTheme(body.dataset.theme==='dark'?'light':'dark')); navButtons.forEach(b=>b.addEventListener('click',()=>showView(b.dataset.view)));
const zeroTrustGroup=$('zeroTrustGroup'); const zeroTrustToggle=$('zeroTrustToggle'); zeroTrustToggle?.addEventListener('click',()=>{const collapsed=zeroTrustGroup.classList.toggle('collapsed');zeroTrustToggle.setAttribute('aria-expanded',String(!collapsed));});

async function loadSummary(){ const d=await api('/api/summary'); const metrics=[['TOTAL SHIPMENTS',d.total_shipments],['IN TRANSIT',d.in_transit],['DELIVERED',d.delivered],['PENDING',d.pending],['ACTIVE VEHICLES',d.active_vehicles],['REVENUE',fmtMoney(d.revenue)]]; $('metricGrid').innerHTML=metrics.map(([k,v])=>`<article class="metric-card"><small>${k}</small><strong>${v}</strong></article>`).join(''); }
async function loadRecent(){ const rows=await api('/api/shipments?limit=7'); $('recentShipmentRows').innerHTML=rows.map(s=>`<tr><td><button class="text-button tracking-link" data-track="${esc(s.tracking_number)}">${esc(s.tracking_number)}</button></td><td>${esc(s.pickup_city)} to ${esc(s.destination_city)}</td><td><span class="status">${esc(s.status)}</span></td><td>${esc(s.driver_name||'Unassigned')}</td></tr>`).join(''); bindTrackingLinks(); }
async function loadShipments(){ const q=encodeURIComponent($('shipmentSearch').value.trim()); const status=encodeURIComponent($('statusFilter').value); const rows=await api(`/api/shipments?limit=100&search=${q}&status=${status}`); state.shipments=rows; $('shipmentRows').innerHTML=rows.map(s=>`<tr><td><button class="text-button tracking-link" data-track="${esc(s.tracking_number)}">${esc(s.tracking_number)}</button></td><td>${esc(s.customer_name)}<br><small>${esc(s.company)}</small></td><td>${esc(s.pickup_city)} to ${esc(s.destination_city)}</td><td>${esc(s.goods_type)}</td><td><span class="status">${esc(s.status)}</span></td><td>${fmtDate(s.expected_delivery)}</td></tr>`).join(''); bindTrackingLinks(); }
function bindTrackingLinks(){ document.querySelectorAll('.tracking-link').forEach(b=>b.addEventListener('click',()=>{ $('trackInput').value=b.dataset.track;showView('track');trackShipment(b.dataset.track); })); }
$('refreshShipments').addEventListener('click',loadShipments); $('statusFilter').addEventListener('change',loadShipments); $('shipmentSearch').addEventListener('input',()=>{clearTimeout(loadShipments.timer);loadShipments.timer=setTimeout(loadShipments,300)});

$('trackForm').addEventListener('submit',e=>{e.preventDefault();trackShipment($('trackInput').value.trim())});
async function trackShipment(tracking){ if(!tracking)return; $('trackingResult').className='tracking-result empty-state';$('trackingResult').textContent='Loading shipment…'; try{ const s=await api(`/api/shipments/${encodeURIComponent(tracking)}`); $('trackingResult').className='tracking-result panel'; $('trackingResult').innerHTML=`<div class="shipment-header"><div><p class="eyebrow">SHIPMENT DETAILS</p><h2>${esc(s.tracking_number)}</h2><p class="muted">${esc(s.customer_name)} · ${esc(s.company)}</p></div><span class="status">${esc(s.status)}</span></div><div class="shipment-detail-grid"><div class="detail"><small>FROM</small><strong>${esc(s.pickup_city)}</strong></div><div class="detail"><small>TO</small><strong>${esc(s.destination_city)}</strong></div><div class="detail"><small>CURRENT LOCATION</small><strong>${esc(s.current_location)}</strong></div><div class="detail"><small>EXPECTED DELIVERY</small><strong>${fmtDate(s.expected_delivery)}</strong></div><div class="detail"><small>GOODS</small><strong>${esc(s.goods_type)}</strong></div><div class="detail"><small>WEIGHT</small><strong>${s.weight_kg} kg</strong></div><div class="detail"><small>DRIVER</small><strong>${esc(s.driver_name||'Unassigned')}</strong></div><div class="detail"><small>VEHICLE</small><strong>${esc(s.registration_number||'Unassigned')}</strong></div></div><p class="eyebrow">TRACKING TIMELINE</p><div class="timeline">${s.events.map((ev,i)=>`<article class="timeline-item"><span class="timeline-mark">${String(i+1).padStart(2,'0')}</span><div><strong>${esc(ev.status)}</strong><p>${esc(ev.location)} · ${fmtDate(ev.event_time)}</p><small>${esc(ev.note)}</small></div></article>`).join('')}</div>`; }catch(err){ $('trackingResult').className='tracking-result empty-state';$('trackingResult').textContent=err.message; } }

$('bookingForm').addEventListener('submit',async e=>{e.preventDefault();const form=new FormData(e.currentTarget);const payload=Object.fromEntries(form.entries());payload.weight_kg=Number(payload.weight_kg);payload.packages=Number(payload.packages);try{const result=await api('/api/shipments',{method:'POST',body:JSON.stringify(payload)});$('bookingResult').innerHTML=`<div class="booking-success"><strong>Booking created: ${esc(result.tracking_number)}</strong><p>Status: ${esc(result.status)} · Amount: ${fmtMoney(result.amount)} · Expected: ${fmtDate(result.expected_delivery)}</p></div>`;$('trackInput').value=result.tracking_number;loadSummary();loadRecent();showToast('Shipment booking saved to database');}catch(err){showToast(err.message,true)}});

async function updateShipment(tracking,status,location){ const result=await api(`/api/shipments/${encodeURIComponent(tracking)}/status`,{method:'PATCH',body:JSON.stringify({status,location,note:'Updated from TRACKIFY operations dashboard'})});showToast(`${result.tracking_number} updated to ${result.status}`);loadSummary();loadRecent();return result; }
$('warehouseUpdate').addEventListener('click',()=>updateShipment($('warehouseTracking').value,$('warehouseStatus').value,$('warehouseLocation').value).catch(e=>showToast(e.message,true)));
$('opsUpdate').addEventListener('click',()=>updateShipment($('opsTracking').value,$('opsStatus').value,$('opsLocation').value).catch(e=>showToast(e.message,true)));

async function loadFleet(){ const [drivers,vehicles]=await Promise.all([api('/api/drivers'),api('/api/vehicles')]);state.drivers=drivers;state.vehicles=vehicles;$('driverSelect').innerHTML=drivers.map(d=>`<option value="${d.id}">${esc(d.driver_code)} · ${esc(d.name)} · ${esc(d.status)}</option>`).join('');$('vehicleSelect').innerHTML=vehicles.map(v=>`<option value="${v.id}">${esc(v.truck_code)} · ${esc(v.registration_number)} · ${esc(v.status)}</option>`).join('');$('driverRows').innerHTML=drivers.slice(0,12).map(d=>`<tr><td>${esc(d.driver_code)}</td><td>${esc(d.name)}</td><td>${esc(d.status)}</td><td>${esc(d.current_city)}</td></tr>`).join('');$('vehicleRows').innerHTML=vehicles.slice(0,12).map(v=>`<tr><td>${esc(v.truck_code)}</td><td>${esc(v.registration_number)}</td><td>${esc(v.status)}</td><td>${v.capacity_tons} t</td></tr>`).join(''); }
$('assignButton').addEventListener('click',async()=>{try{const result=await api(`/api/shipments/${encodeURIComponent($('fleetTracking').value)}/assign`,{method:'POST',body:JSON.stringify({driver_id:Number($('driverSelect').value),vehicle_id:Number($('vehicleSelect').value)})});showToast(`${result.driver} assigned with ${result.vehicle}`);loadFleet();loadSummary();}catch(e){showToast(e.message,true)}});

async function loadNotifications(){const rows=await api('/api/notifications?limit=40');$('notificationList').innerHTML=rows.map(n=>`<article class="notification-item"><h3>${esc(n.title)}</h3><p>${esc(n.message)}</p><small>${esc(n.tracking_number||'General')} · ${fmtDate(n.created_at)}</small></article>`).join('');}
const settingsTheme=$('settingsTheme'), settingsAlerts=$('settingsAlerts'), settingsCompact=$('settingsCompact');
function loadBasicSettings(){
  if(settingsTheme) settingsTheme.value=body.dataset.theme||'dark';
  if(settingsAlerts) settingsAlerts.checked=localStorage.getItem('trackifySecurityAlerts')!=='off';
  if(settingsCompact) settingsCompact.checked=localStorage.getItem('trackifyCompactLayout')==='on';
  body.classList.toggle('compact-layout',settingsCompact?.checked||false);
}
$('saveSettings')?.addEventListener('click',()=>{
  const theme=settingsTheme?.value||'dark';
  body.dataset.theme=theme;
  localStorage.setItem('trackifyTheme',theme);
  localStorage.setItem('trackifySecurityAlerts',settingsAlerts?.checked?'on':'off');
  localStorage.setItem('trackifyCompactLayout',settingsCompact?.checked?'on':'off');
  body.classList.toggle('compact-layout',settingsCompact?.checked||false);
  showToast('Settings saved');
});
settingsTheme?.addEventListener('change',()=>{body.dataset.theme=settingsTheme.value});
settingsCompact?.addEventListener('change',()=>body.classList.toggle('compact-layout',settingsCompact.checked));
loadBasicSettings();


function renderSecurityDecision(result){
  const blocked=result.decision!=='ALLOWED';
  const el=$('securityDecision');
  el.className=`security-decision ${blocked?'blocked':'allowed'}`;
  el.innerHTML=`<strong>${esc(result.decision)}</strong><p>${esc(result.source_service)} → ${esc(result.target_service)}</p><p>${esc(result.action)} · ${esc(result.reason)}</p><span class="${result.latency_ms<=15?'security-latency-ok':'security-latency-high'}">Proxy validation ${result.latency_ms} ms</span>${result.token_jti?`<code>jti: ${esc(result.token_jti)}</code>`:''}`;
}

async function loadSecurity(){
  if(state.user?.role!=='admin') return;
  try{
    const d=await api('/api/security/summary');
    const metrics=[['TOTAL CHECKS',d.total],['ALLOWED',d.allowed],['BLOCKED',d.blocked],['LATERAL ALERTS',d.lateral_movement],['AVG OVERHEAD',`${d.average_latency_ms} ms`],['TARGET','≤ 15 ms']];
    $('securityMetricGrid').innerHTML=metrics.map(([k,v])=>`<article class="metric-card"><small>${k}</small><strong>${v}</strong></article>`).join('');
    $('securityEventRows').innerHTML=d.events.length?d.events.map(e=>`<tr><td>${fmtDate(e.event_time)}</td><td>${esc(e.source_service)}</td><td>${esc(e.target_service)}</td><td>${esc(e.action)}</td><td><span class="status">${esc(e.decision)}</span></td><td>${esc(e.reason)}</td><td class="${e.latency_ms<=15?'security-latency-ok':'security-latency-high'}">${e.latency_ms} ms</td></tr>`).join(''):'';
  }catch(e){showToast(e.message,true)}
}

document.querySelectorAll('.security-demo').forEach(button=>button.addEventListener('click',async()=>{
  try{
    const result=await api('/api/security/demo',{method:'POST',body:JSON.stringify({scenario:button.dataset.scenario})});
    renderSecurityDecision(result);
    await loadSecurity();
    showToast(result.decision==='ALLOWED'?'Request allowed by Zero Trust policy':'Threat blocked by Zero Trust policy',result.decision!=='ALLOWED');
  }catch(e){
    if(e.detail) renderSecurityDecision(e.detail);
    await loadSecurity();
    showToast(e.message,true);
  }
}));

$('clearSecurityEvents')?.addEventListener('click',async()=>{
  try{await api('/api/security/events',{method:'DELETE'});$('securityDecision').className='security-decision empty-state';$('securityDecision').textContent='Run a scenario to inspect the Zero Trust decision.';await loadSecurity();showToast('Security audit log cleared');}catch(e){showToast(e.message,true)}
});



function renderMLDecision(result){
  const blocked=result.response_action==='BLOCK_AND_QUARANTINE';
  const el=$('mlDecision');
  el.className=`security-decision ${blocked?'blocked':'allowed'}`;
  el.innerHTML=`<strong>${esc(result.prediction)} · ${esc(result.risk_level)}</strong><p>${esc(result.source_service)} → ${esc(result.target_service)}</p><p>${esc(result.action)}</p><span class="${blocked?'security-latency-high':'security-latency-ok'}">Anomaly score ${result.anomaly_score}</span><code>${esc(result.response_action)}</code>`;
}

async function loadML(){
  if(state.user?.role!=='admin') return;
  try{
    const d=await api('/api/ml/summary');
    const metrics=[['ANALYSED REQUESTS',d.total],['ANOMALIES',d.anomalies],['CRITICAL',d.critical],['AVERAGE SCORE',d.average_score],['MODEL','Isolation Forest'],['TRAINING SET','1,800 normal requests']];
    $('mlMetricGrid').innerHTML=metrics.map(([k,v])=>`<article class="metric-card"><small>${k}</small><strong>${v}</strong></article>`).join('');
    $('mlEventRows').innerHTML=d.events.length?d.events.map(e=>`<tr><td>${fmtDate(e.event_time)}</td><td>${esc(e.source_service)}</td><td>${esc(e.target_service)}</td><td>${esc(e.action)}</td><td>${e.anomaly_score}</td><td><span class="status">${esc(e.risk_level)}</span></td><td>${esc(e.response_action)}</td></tr>`).join(''):'';
  }catch(e){showToast(e.message,true)}
}

document.querySelectorAll('.ml-demo').forEach(button=>button.addEventListener('click',async()=>{
  try{
    const result=await api('/api/ml/demo',{method:'POST',body:JSON.stringify({scenario:button.dataset.scenario})});
    renderMLDecision(result); await loadML();
    showToast(result.prediction==='ANOMALY'?'Anomalous behavior detected':'Behavior matches normal operations',result.prediction==='ANOMALY');
  }catch(e){showToast(e.message,true)}
}));

$('retrainModel')?.addEventListener('click',async()=>{
  try{const result=await api('/api/ml/retrain',{method:'POST'});showToast(`${result.model} retrained with ${result.training_samples} samples`);await loadML();}catch(e){showToast(e.message,true)}
});


function renderIncidentDecision(result){
  const incident=result.incident;
  const el=$('incidentDecision');
  if(!result.incident_created){
    el.className='security-decision allowed';
    el.innerHTML=`<strong>NO INCIDENT CREATED</strong><p>${esc(result.analysis.risk_level)} risk · score ${result.analysis.anomaly_score}</p>`;
    return;
  }
  el.className='security-decision blocked';
  el.innerHTML=`<strong>${esc(incident.incident_id)} · CONTAINED</strong><p>${esc(incident.actor_id)} attempted ${esc(incident.action)}</p><p>Request blocked · session terminated · token revoked · identity quarantined</p><span class="security-latency-high">Risk score ${incident.risk_score}</span><code>AES-256-GCM evidence · SHA-256 ${esc(incident.sha256.slice(0,18))}…</code>`;
}

async function verifyEvidence(incidentId){
  try{
    const result=await api(`/api/incidents/${encodeURIComponent(incidentId)}/verify`);
    showToast(result.valid?`Evidence ${incidentId} verified`:`Evidence verification failed`,!result.valid);
  }catch(e){showToast(e.message,true)}
}


async function loadIncidents(){
  if(state.user?.role!=='admin') return;
  try{
    const d=await api('/api/incidents');
    const latest=d.incidents[0];
    $('incidentDecision').innerHTML=latest?`<div class="response-steps"><span>Request blocked</span><span>Session terminated</span><span>Token revoked</span><span>Identity quarantined</span><span>Incident saved</span></div><p><strong>${esc(latest.incident_id)}</strong> · ${esc(latest.action)} · ${esc(latest.risk_level)} risk</p>`:'';
    $('incidentRows').innerHTML=d.incidents.length?d.incidents.map(i=>`<tr><td>${esc(i.incident_id)}</td><td>${esc(i.actor_id)}<br><small>${esc(i.actor_type)}</small></td><td>${esc(i.source_service)} → ${esc(i.target_service)}<br><small>${esc(i.action)}</small></td><td><span class="status">${esc(i.risk_level)} · ${i.risk_score}</span></td><td>${esc(i.response_action).replaceAll('_',' ')}</td><td>${fmtDate(i.created_at)}</td><td>${esc(i.status)}</td></tr>`).join(''):'';
    $('quarantineRows').innerHTML=d.quarantined.length?d.quarantined.map(q=>`<tr><td>${esc(q.identity)}</td><td>${esc(q.reason)}</td><td>${fmtDate(q.quarantined_at)}</td></tr>`).join(''):'';
    $('revokedRows').innerHTML=d.revoked_tokens.length?d.revoked_tokens.map(t=>`<tr><td>${esc(t.token_id)}</td><td>${esc(t.reason)}</td><td>${fmtDate(t.revoked_at)}</td></tr>`).join(''):'';
  }catch(e){showToast(e.message,true)}
}


function scoreSparkline(scores){
  if(!scores.length)return '';
  const vals=scores.slice().reverse().map(v=>Math.max(0,Math.min(100,Number(v)||0)));
  const w=620,h=210,left=42,right=18,top=18,bottom=34;
  const plotW=w-left-right,plotH=h-top-bottom;
  const x=i=>left+(i/(Math.max(1,vals.length-1)))*plotW;
  const y=v=>top+((100-v)/100)*plotH;
  const pts=vals.map((v,i)=>`${x(i)},${y(v)}`).join(' ');
  const area=`${left},${y(0)} ${pts} ${x(vals.length-1)},${y(0)}`;
  const lastX=x(vals.length-1), lastY=y(vals[vals.length-1]);
  return `<svg class="soc-score-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Isolation Forest risk score over recent events"><defs><linearGradient id="riskLineGradient" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="var(--chart-start)"></stop><stop offset="100%" stop-color="var(--chart-end)"></stop></linearGradient><linearGradient id="riskAreaGradient" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="var(--chart-end)" stop-opacity="0.32"></stop><stop offset="100%" stop-color="var(--chart-start)" stop-opacity="0.05"></stop></linearGradient></defs>
    <rect x="${left}" y="${y(30)}" width="${plotW}" height="${y(0)-y(30)}" class="chart-zone-low"></rect>
    <rect x="${left}" y="${y(70)}" width="${plotW}" height="${y(30)-y(70)}" class="chart-zone-medium"></rect>
    <rect x="${left}" y="${y(100)}" width="${plotW}" height="${y(70)-y(100)}" class="chart-zone-high"></rect>
    ${[0,30,70,100].map(v=>`<line x1="${left}" y1="${y(v)}" x2="${w-right}" y2="${y(v)}" class="chart-grid"></line><text x="7" y="${y(v)+4}" class="chart-label">${v}</text>`).join('')}
    <text x="${w-right-4}" y="${y(70)-6}" text-anchor="end" class="chart-threshold">High-risk threshold</text>
    <polygon points="${area}" class="chart-area"></polygon>
    <polyline points="${pts}" class="chart-line"></polyline>
    <circle cx="${lastX}" cy="${lastY}" r="7" class="chart-point"></circle>
    <text x="${left}" y="${h-8}" class="chart-label">Older events</text>
    <text x="${w-right}" y="${h-8}" text-anchor="end" class="chart-label">Latest event</text>
  </svg>`;
}
function mitreFor(action){
  const a=String(action||'').toLowerCase();
  if(a.includes('bulk_export'))return {type:'Insider Data Export',tactic:'Collection and Exfiltration',technique:'T1005 — Data from Local System',techniques:['T1078 Valid Accounts','T1005 Data from Local System','T1041 Exfiltration Over C2 Channel'],chain:['Valid account','Abnormal data access','Bulk export','Containment'],impact:'Sensitive logistics and customer records may be exposed.',remedy:['Keep the identity quarantined','Rotate the user credentials','Review export history and destination','Validate customer-data access logs']};
  if(a.includes('gps_spoof'))return {type:'GPS Spoofing',tactic:'Impact and Defense Evasion',technique:'Operational location manipulation',techniques:['T1565 Data Manipulation','T1499 Endpoint Denial of Service','Operational GPS Spoofing'],chain:['Compromised device','False coordinates','Route deviation','Fleet alert'],impact:'Reported vehicle location may be false, affecting shipment visibility.',remedy:['Keep the GPS device quarantined','Verify the vehicle using a secondary channel','Inspect recent telemetry','Validate the shipment route']};
  return {type:'Lateral Movement',tactic:'Lateral Movement',technique:'T1021 — Remote Services',techniques:['T1078 Valid Accounts','T1021 Remote Services','T1550 Use Alternate Authentication Material'],chain:['Compromised GPS service','Unauthorized payment request','Policy denial','Token revocation'],impact:'A compromised service attempted to reach an unauthorized payment component.',remedy:['Keep the service token revoked','Inspect the source service','Validate payment-service logs','Rotate service credentials']};
}

const socPanels={};
let activeSocPanel='';
function incidentTimelineHtml(events){
  if(!events.length)return '';
  const labels=['Preparation','Identification','Containment','Eradication','Recovery','Lessons Learned','Testing'];
  const stages=events.slice(0,7);
  return `<div class="incident-timeline-full"><div class="timeline-track">${stages.map((e,i)=>`<div class="timeline-stage"><span class="timeline-dot"></span><strong>${labels[i]||esc(e.event)}</strong><time>${new Date(e.time).toLocaleTimeString('en-IN')}</time></div>`).join('')}</div><div class="timeline-duration-row">${stages.map((e,i)=>`<span>${labels[i]||'Review'}</span>`).join('')}</div></div>`;
}
function zeroTrustPanelHtml(events,incident){
  return `<div class="authorization-workspace"><div class="authorization-table"><div class="auth-header"><span>Time</span><span>Source</span><span>Destination</span><span>Decision</span></div>${events.map(e=>`<button type="button" class="auth-row"><time>${new Date(e.event_time).toLocaleTimeString('en-IN')}</time><strong>${esc(e.source_service)}</strong><strong>${esc(e.target_service)}</strong><span class="decision-${e.decision==='BLOCKED'?'blocked':'allowed'}">${esc(e.decision)}</span><small>${esc(e.reason)}</small></button>`).join('')}</div><aside class="authorization-detail"><p class="eyebrow">AUTHORIZATION FAILURE</p><h3>${esc(incident.source_service)} → ${esc(incident.target_service)}</h3><dl><div><dt>Identity</dt><dd>${esc(incident.actor_id)}</dd></div><div><dt>Policy result</dt><dd>${esc(incident.zero_trust_decision||'Denied')}</dd></div><div><dt>Reason</dt><dd>Caller is not authorized for the requested service boundary.</dd></div><div><dt>Response</dt><dd>${esc(incident.response_action).replaceAll('_',' ')}</dd></div></dl></aside></div>`;
}
function aiPanelHtml(events,incident){
  const current=events[0];
  const risk=Math.max(0,Math.min(100,Math.round(Number(current?.anomaly_score||incident.risk_score||0)*100)));
  const severity=esc(current?.risk_level||incident.risk_level);
  return `<div class="ai-workspace"><div class="ai-chart-wrap">${scoreSparkline(events.map(x=>Number(x.anomaly_score)*100))}<div class="risk-legend"><span><i class="legend-risk"></i>Risk Trend</span><span><i class="legend-threshold"></i>Alert Threshold</span><span><i class="legend-current"></i>Current Event</span></div></div><aside class="ai-summary"><p class="eyebrow">ISOLATION FOREST</p><strong class="ai-risk-value">${risk}<small>/100</small></strong><dl><div><dt>Prediction</dt><dd>${esc(current?.prediction||'ANOMALY')}</dd></div><div><dt>Severity</dt><dd>${severity}</dd></div><div><dt>Model</dt><dd>Isolation Forest</dd></div><div><dt>Processing</dt><dd>${Number(current?.latency_ms||0).toFixed(2)} ms</dd></div><div><dt>Status</dt><dd>${esc(incident.status)}</dd></div></dl></aside></div>`;
}
function mitrePanelHtml(incident){
  const m=mitreFor(incident.action);
  return `<div class="mitre-workspace"><div class="mitre-cycle"><div class="incident-core"><small>CURRENT INCIDENT</small><strong>${m.type}</strong><span>${esc(incident.risk_level)} severity</span></div>${m.chain.map((step,i)=>`<div class="cycle-node node-${i+1}"><strong>${step}</strong></div>`).join('')}</div><div class="mitre-detail-list"><div><p class="eyebrow">MITRE ATT&CK TACTIC</p><h3>${m.tactic}</h3><p>${m.technique}</p></div><div><p class="eyebrow">TECHNIQUES</p><ul>${m.techniques.map(x=>`<li>${x}</li>`).join('')}</ul></div><div><p class="eyebrow">BUSINESS IMPACT</p><p>${m.impact}</p></div><div><p class="eyebrow">RECOMMENDED REMEDIATION</p><ul>${m.remedy.map(x=>`<li>${x}</li>`).join('')}</ul></div></div></div>`;
}
function openSocPanel(key){
  if(!socPanels[key])return;
  activeSocPanel=key;
  document.querySelectorAll('.soc-compact-card').forEach(c=>c.classList.toggle('active',c.dataset.socCard===key));
  const titles={'zero-trust':'Zero Trust Stream','ai':'AI Prediction','timeline':'Incident Timeline','mitre':'MITRE ATT&CK & Response'};
  $('socExpandedTitle').textContent=titles[key];
  $('socExpandedContent').innerHTML=socPanels[key];
  $('socExpandedPanel').classList.remove('hidden');
}
document.querySelectorAll('.soc-compact-card').forEach(card=>card.addEventListener('click',()=>openSocPanel(card.dataset.socCard)));
$('socClosePanel')?.addEventListener('click',()=>{$('socExpandedPanel').classList.add('hidden');activeSocPanel='';document.querySelectorAll('.soc-compact-card').forEach(c=>c.classList.remove('active'));});

async function loadSoc(){
  if(state.user?.role!=='admin') return;
  try{
    const [d,t]=await Promise.all([api('/api/soc/overview'),api('/api/soc/timeline')]);
    const incident=d.recent_incidents?.[0];
    document.querySelectorAll('.soc-compact-card').forEach(card=>card.classList.toggle('has-data',Boolean(incident)));
    if(!incident){Object.keys(socPanels).forEach(k=>delete socPanels[k]);$('socExpandedPanel').classList.add('hidden');return;}
    const sec=d.recent_security.filter(x=>new Date(x.event_time)>=new Date(incident.created_at)-2000).slice(0,8);
    const ml=d.recent_ml.filter(x=>new Date(x.event_time)>=new Date(incident.created_at)-2000).slice(0,12);
    const timeline=t.events.filter(e=>e.incident_id===incident.incident_id);
    socPanels['zero-trust']=zeroTrustPanelHtml(sec,incident);
    socPanels.ai=aiPanelHtml(ml,incident);
    socPanels.timeline=incidentTimelineHtml(timeline);
    socPanels.mitre=mitrePanelHtml(incident);
    $('socZeroTrustPreview').innerHTML=`<span>${sec.length}</span><small>decisions</small>`;
    $('socAiPreview').innerHTML=`<span>${Math.round(Number(ml[0]?.anomaly_score||incident.risk_score)*100)}</span><small>risk</small>`;
    $('socTimelinePreview').innerHTML=`<span>${timeline.length}</span><small>stages</small>`;
    $('socMitrePreview').innerHTML=`<span>Mapped</span><small>techniques</small>`;
    if(activeSocPanel)openSocPanel(activeSocPanel);
  }catch(e){showToast(e.message,true)}
}
async function updateAlertDot(){
  if(state.user?.role!=='admin'||!state.token)return;
  try{const d=await api('/api/alerts/status');$('zeroTrustAlert')?.classList.toggle('hidden',!d.has_unseen);}catch(_e){}
}
async function markAlertsSeen(){try{await api('/api/alerts/seen',{method:'POST'});$('zeroTrustAlert')?.classList.add('hidden');}catch(_e){}}
setInterval(()=>{updateAlertDot();if(document.getElementById('view-soc')?.classList.contains('active'))loadSoc();},3000);

applyTheme(localStorage.getItem('trackify-theme')||'dark');
if(state.token&&state.user) enterApp();


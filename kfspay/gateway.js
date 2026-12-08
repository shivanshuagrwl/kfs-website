// KFS PAY, built into the main KFS server (mounted at /kfspay, same Render service).
// Zero extra dependencies. UPI IDs, keys, payments live in ONE Supabase row (table kfspay_store), AES-256-GCM encrypted
// with a key derived from SETTINGS_ENC_KEY (or JWT_SECRET). Nothing about banks/UPI is ever in env or GitHub.
const crypto=require('crypto'),fs=require('fs'),path=require('path');
module.exports=function createKfsPay(o){
const supabase=o.supabase,PREFIX=o.prefix||'/kfspay',PUB=(o.publicUrl||'')+PREFIX,DEV=process.env.DEV==='1';
const ASSETS={'/logo.png':[o.logoPath,'image/png',86400],'/kfspay-qr.js':[o.qrPath,'application/javascript; charset=utf-8',3600]};
const APP_HTML=path.join(__dirname,'app.html');
// lifecycle hooks for the host site (onPaid / onRejected). Fire-and-forget: a host error never blocks the gateway.
const hook=(name,p)=>{const f=o[name];if(typeof f!=='function')return;Promise.resolve().then(()=>f(p)).catch(e=>console.error('[kfspay] '+name+' hook failed:',e.message))};
const keyMat=()=>{const m=process.env.SETTINGS_ENC_KEY||process.env.JWT_SECRET;if(!m)throw new Error('SETTINGS_ENC_KEY (or JWT_SECRET) must be set');return crypto.createHash('sha256').update('kfspay-data-v1|'+m).digest()};
const seal=t=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',keyMat(),iv);c.setAAD(Buffer.from('kfspay_store'));const ct=Buffer.concat([c.update(t,'utf8'),c.final()]);return 'enc:v1:'+[iv,c.getAuthTag(),ct].map(b=>b.toString('base64url')).join('.')};
const unseal=t=>{const[iv,tag,ct]=t.slice(7).split('.').map(x=>Buffer.from(x,'base64url')),d=crypto.createDecipheriv('aes-256-gcm',keyMat(),iv);d.setAAD(Buffer.from('kfspay_store'));d.setAuthTag(tag);return Buffer.concat([d.update(ct),d.final()]).toString('utf8')};
let db={merchants:{},payments:{},forms:{}},ready=false,loadErr='';
// ---- persistence: load once at boot; NEVER write until a load succeeded (a failed read must not overwrite real data with an empty db)
async function init(){
 try{const{data,error}=await supabase.from('kfspay_store').select('data').eq('id','main').maybeSingle();if(error)throw new Error(error.message);
  if(data&&data.data){const raw=String(data.data);db=JSON.parse(raw.startsWith('enc:v1:')?unseal(raw):raw)}
  db.merchants=db.merchants||{};db.payments=db.payments||{};db.forms=db.forms||{};ready=true;loadErr='';console.log('[kfspay] loaded',Object.keys(db.merchants).length,'merchant(s),',Object.keys(db.payments).length,'payment(s)')}
 catch(e){ready=false;loadErr=e.message;console.error('[kfspay] could not load store:',e.message,'(retrying in 15s; payments paused)');setTimeout(init,15e3)}}
const prune=()=>{const cut=Date.now()-7*864e5;for(const[id,p]of Object.entries(db.payments))if(p.created<cut&&!['paid','submitted'].includes(p.status))delete db.payments[id]};
let dirty=false,flushing=null;
async function flush(){try{while(dirty){dirty=false;prune();const{error}=await supabase.from('kfspay_store').upsert({id:'main',data:seal(JSON.stringify(db)),updated_at:new Date().toISOString()},{onConflict:'id'});
  if(error){dirty=true;console.error('[kfspay] save failed, retrying:',error.message);await new Promise(r=>setTimeout(r,3000))}}}finally{flushing=null}}
const save=()=>{if(!ready)return Promise.reject(new Error('store not loaded'));dirty=true;if(!flushing)flushing=flush();return flushing};
const sha=s=>crypto.createHash('sha256').update(s).digest('hex'),rid=n=>crypto.randomBytes(n).toString('hex');
const UPI=/^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$/,hits=new Map();
const limited=(ip,max=40)=>{const m=Math.floor(Date.now()/6e4),k=ip+m,n=(hits.get(k)||0)+1;hits.set(k,n);if(hits.size>5e3)hits.clear();return n>max};
const send=(res,c,o)=>{res.writeHead(c,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(o))};
const fail=(res,c,e)=>send(res,c,{error:e});
const body=req=>new Promise(r=>{let s='';req.on('data',d=>{s+=d;if(s.length>1e4)req.destroy()});req.on('end',()=>{try{r(JSON.parse(s||'{}'))}catch{r({})}})});
const eq=(a,b)=>{try{return a.length===b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b))}catch{return false}};
const auth=req=>{const t=(req.headers.authorization||'').replace(/^Bearer /,'').trim();if(!t||t.length>128)return null;const h=sha(t);for(const m of Object.values(db.merchants)){if(eq(m.keyHash,h)){req._t=false;return m}if(m.testKeyHash&&eq(m.testKeyHash,h)){req._t=true;return m}}return null};
const okUrl=(u,https)=>{try{const x=new URL(u);return https&&!DEV?x.protocol==='https:':/^https?:$/.test(x.protocol)}catch{return false}};
// webhooks are fetched by this server: refuse loopback / private / metadata hosts so a merchant can't aim it at our own network
const privHost=h=>/^(localhost|.*\.local|.*\.internal)$/i.test(h)||/^\[?(::1?|f[cd][0-9a-f]{2}:|fe80:)/i.test(h)||/^(0|10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(h);
const okHook=u=>{if(!okUrl(u,true))return false;if(DEV)return true;try{return !privHost(new URL(u).hostname)}catch{return false}};
const fh=new Map();const fLimited=ip=>{const k=ip+Math.floor(Date.now()/6e5),n=(fh.get(k)||0)+1;fh.set(k,n);if(fh.size>5e3)fh.clear();return n>6};
// mode: 'both' (auto SMS match + UTR fallback, default) | 'auto' (SMS match only, 90s) | 'manual' (UTR + admin confirm, exact amount, no paise bump)
const MODES=['auto','manual','both'];
function mk(m,amt,order_id,note,meta,test,ret,mode){mode=MODES.includes(mode)?mode:'both';const manual=mode==='manual';const used=new Set(Object.values(db.payments).filter(x=>x.mid===m.id&&!!x.test===!!test&&['created','submitted'].includes(view(x).status)).map(x=>x.pay_amount||x.amount));let k=0;while(!test&&!manual&&used.has(Math.round((amt+k/100)*100)/100)&&k<99)k++;if(k>=99)return null;
 const now=Date.now(),id=rid(8);return db.payments[id]={id,mid:m.id,test:!!test,mode,amount:amt,pay_amount:Math.round((amt+k/100)*100)/100,order_id,note,return_url:ret||'',meta,status:'created',exp:now+(mode==='auto'?1e5:18e5),ui_exp:now+(manual?18e5:9e4),created:now}}
const view=p=>{if(p.status==='created'&&Date.now()>p.exp)p.status='expired';return p};
async function fire(p,m,i=0){if(!m.webhook)return;const ts=String(Date.now()),b=JSON.stringify({event:p.status==='paid'?'payment.paid':'payment.failed',livemode:!p.test,answers:p.meta,payment_id:p.id,order_id:p.order_id,amount:p.amount,currency:'INR',utr:p.utr,paid_at:p.paid_at});
 const sig=crypto.createHmac('sha256',m.secret).update(ts+'.'+b).digest('hex');
 try{const r=await fetch(m.webhook,{method:'POST',headers:{'Content-Type':'application/json','X-UPI-Timestamp':ts,'X-KFS-Mode':p.test?'test':'live','X-UPI-Signature':sig},body:b,redirect:'error',signal:AbortSignal.timeout(8000)});if(!r.ok)throw 0}
 catch{if(i<3)setTimeout(()=>fire(p,m,i+1),[2e3,1e4,6e4][i])}}
async function markPaid(p){p.status='paid';p.paid_at=new Date().toISOString();await save();fire(p,db.merchants[p.mid]);mail(p,db.merchants[p.mid]);hook('onPaid',p)}
async function mail(p,m){const k=process.env.BREVO_KEY,from=process.env.MAIL_FROM;if(!k||!from)return;
 const to=Object.values(p.meta||{}).find(v=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v));if(!to)return;const e=x=>String(x??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
 const rows=[['Paid to',m.name],['Amount','₹'+p.pay_amount.toFixed(2)],['UTR',p.utr||'-'],['Order',p.order_id||'-'],['Date',new Date(p.paid_at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})],...Object.entries(p.meta||{})];
 try{await fetch(process.env.MAIL_URL||'https://api.brevo.com/v3/smtp/email',{method:'POST',headers:{'api-key':k,'Content-Type':'application/json'},signal:AbortSignal.timeout(8000),
  body:JSON.stringify({sender:{name:m.name,email:from},to:[{email:to}],subject:(p.test?'[TEST] ':'')+'Payment receipt - '+m.name,htmlContent:'<h2>Payment received ✓</h2><table cellpadding="6">'+rows.map(x=>`<tr><td><b>${e(x[0])}</b></td><td>${e(x[1])}</td></tr>`).join('')+'</table><p>Thank you!</p>'})})}catch{}}
const mine=(p,m)=>p&&p.mid===m.id;
const pub=(p,full)=>({mode:p.test?'test':'live',confirm_mode:p.mode||'both',meta:full?p.meta:undefined,id:p.id,merchant:db.merchants[p.mid].name,amount:p.amount,pay_amount:p.pay_amount||p.amount,note:p.note,order_id:p.order_id,status:p.status,utr:p.utr,exp:p.exp,ui_exp:p.ui_exp,paid_at:p.paid_at,
 upi_link:`upi://pay?pa=${encodeURIComponent(db.merchants[p.mid].upi)}&pn=${encodeURIComponent(db.merchants[p.mid].name)}&am=${(p.pay_amount||p.amount).toFixed(2)}&cu=INR&tn=${encodeURIComponent(p.note||p.order_id||'Payment')}&tr=${p.id}`,
 return_url:p.status==='paid'?p.return_url:undefined});
const handler=async(req,res)=>{
 const u=new URL(req.url,'http://x'),P=u.pathname,ip=req.ip||req.socket.remoteAddress;
 res.setHeader('Referrer-Policy','no-referrer');
 if(!ready)return fail(res,503,'KFS Pay is starting up, try again in a few seconds');
 if(!P.startsWith('/api/')){
  const A=ASSETS[P];if(A){try{const b=fs.readFileSync(A[0]);res.writeHead(200,{'Content-Type':A[1],'Cache-Control':'public,max-age='+A[2],'X-Content-Type-Options':'nosniff'});return res.end(b)}catch{return fail(res,404,'Not found')}}
  if(P==='/'){res.writeHead(302,{Location:PREFIX+'/dashboard'});return res.end()}
  if(P==='/dashboard'||P.startsWith('/pay/')||P.startsWith('/f/')){
   const n=rid(16);let h;try{h=fs.readFileSync(APP_HTML,'utf8').split('__B__').join(PREFIX)}catch{return fail(res,500,'App missing')}
   h=h.replace(/<(script|style)([ >])/g,'<$1 nonce="'+n+'"$2');
   res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Permissions-Policy':'camera=(),microphone=(),geolocation=()',
    'Content-Security-Policy':`default-src 'none'; script-src 'nonce-${n}' 'self'; style-src 'nonce-${n}' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
    ...(PUB.startsWith('https')?{'Strict-Transport-Security':'max-age=31536000'}:{})});
   return res.end(h)}
  return fail(res,404,'Not found')}
 let m=auth(req);
 // merchant keys (e.g. the main site polling status for every buyer) get a high per-key budget; everyone else is limited per IP
 if(limited(m?'k'+m.id:ip,m?1200:40))return fail(res,429,'Too many requests, slow down');
 if(P==='/api/merchants'||P==='/api/config')return fail(res,404,'Set up KFS Pay from Admin > Site Settings > Payment Gateway');
 let r=P.match(/^\/api\/public\/([a-f0-9]{16})(\/utr|\/test-pay)?$/);
 if(r){const p=db.payments[r[1]];if(!p)return fail(res,404,'Payment not found');view(p);
  if(!r[2]&&req.method==='GET')return send(res,200,pub(p));
  if(r[2]==='/test-pay'&&req.method==='POST'){if(!p.test)return fail(res,400,'Only for test payments');if(!['created','rejected'].includes(p.status))return fail(res,409,'This payment is '+p.status);
   const u=String((await body(req)).upi||'').trim().toLowerCase();
   if(u==='success@kfspay'){p.utr='TEST'+String(Math.floor(Math.random()*1e8)).padStart(8,'0');await markPaid(p)}
   else if(u==='failure@kfspay'){p.status='rejected';await save();fire(p,db.merchants[p.mid])}
   else return fail(res,400,'Use success@kfspay or failure@kfspay');
   return send(res,200,pub(p))}
  if(r[2]==='/utr'&&req.method==='POST'){if(p.test)return fail(res,400,'Test mode: use a test UPI ID');if(p.mode==='auto')return fail(res,403,'Manual confirmation is turned off for this payment. Please start again.');const b=await body(req),utr=String(b.utr||'').trim();
   if(!['created','rejected'].includes(p.status))return fail(res,409,'This payment is '+p.status);
   if(!/^\d{12}$/.test(utr))return fail(res,400,'Enter the 12-digit UPI transaction ID from your UPI app');
   if(Object.values(db.payments).some(x=>x.utr===utr&&['submitted','paid'].includes(x.status)))return fail(res,409,'That UTR was already used');
   if((p.tries=(p.tries||0)+1)>5)return fail(res,429,'Too many attempts');
   p.utr=utr;p.status='submitted';await save();return send(res,200,pub(p))}}
 let f=P.match(/^\/api\/forms\/([a-f0-9]{12})(\/submit)?$/);
 if(f){const F=db.forms[f[1]];if(!F)return fail(res,404,'Form not found');
  if(!f[2]&&req.method==='GET')return send(res,200,{title:F.title,merchant:db.merchants[F.mid].name,amount:F.amount,fields:F.fields,test:!!F.test});
  if(f[2]&&req.method==='POST'){if(fLimited(ip))return fail(res,429,'Too many tries. Wait a few minutes.');
   const b=await body(req),a={};for(const l of F.fields){const v=String((b.answers||{})[l]||'').trim().slice(0,100);if(!v)return fail(res,400,'Please fill: '+l);a[l]=v}
   const p=mk(db.merchants[F.mid],F.amount,'F-'+F.id.slice(0,4)+'-'+rid(2),F.title,a,!!F.test);if(!p)return fail(res,429,'Busy right now, try again in a minute');await save();return send(res,201,{pay_id:p.id})}}
 // --- merchant
 if(!m)return fail(res,401,'Invalid API key');
 if(req.method==='POST'&&P==='/api/payments'){const b=await body(req),amt=Math.round(Number(b.amount)*100)/100;
  if(!(amt>=1&&amt<=100000))return fail(res,400,'Amount must be ₹1 to ₹1,00,000');
  if(b.return_url&&!okUrl(b.return_url))return fail(res,400,'Bad return_url');
  const p0=mk(m,amt,String(b.order_id||'').slice(0,40),String(b.note||'').slice(0,50),undefined,!!req._t,b.return_url||'',b.confirm_mode);if(!p0)return fail(res,429,'Too many open payments at this amount');const id=p0.id;await save();
  return send(res,201,{...pub(db.payments[id]),pay_url:`${PUB}/pay/${id}`})}
 if(req.method==='POST'&&P==='/api/test-key'){if(req._t)return fail(res,400,'Use your live key');const k='upk_test_'+rid(24);m.testKeyHash=sha(k);await save();return send(res,200,{test_api_key:k})}
 if(P==='/api/settings'){if(req.method==='POST'){const b=await body(req);
   if((b.name!==undefined||b.upi!==undefined)&&req._t)return fail(res,403,'Use your live key to change the receiving account');
   if(b.webhook!==undefined&&b.webhook&&!okHook(b.webhook))return fail(res,400,'Webhook must be a public https:// URL');
   if(b.name!==undefined){const n=String(b.name).trim();if(!n||n.length>60)return fail(res,400,'Enter a display name')}
   if(b.upi!==undefined&&!UPI.test(String(b.upi).trim()))return fail(res,400,'That UPI ID looks invalid (example: name@okhdfc)');
   if(b.webhook!==undefined)m.webhook=String(b.webhook||'');if(b.name!==undefined)m.name=String(b.name).trim();if(b.upi!==undefined)m.upi=String(b.upi).trim();save()}
  return send(res,200,{name:m.name,upi:m.upi,webhook:m.webhook,mode:req._t?'test':'live',email_receipts:!!(process.env.BREVO_KEY&&process.env.MAIL_FROM)})}
 if(req.method==='POST'&&P==='/api/forms'){const b=await body(req),amt=Math.round(Number(b.amount)*100)/100,fl=[...new Set((Array.isArray(b.fields)?b.fields:[]).map(x=>String(x).trim().slice(0,30)).filter(Boolean))].slice(0,8);
  if(!b.title||b.title.length>60||!(amt>=1&&amt<=100000)||!fl.length)return fail(res,400,'Need a title, an amount and 1–8 fields');
  const id=rid(6);db.forms[id]={id,mid:m.id,test:!!req._t,title:b.title.trim(),amount:amt,fields:fl};await save();return send(res,201,db.forms[id])}
 if(req.method==='GET'&&P==='/api/forms')return send(res,200,Object.values(db.forms).filter(x=>x.mid===m.id&&!!x.test===!!req._t));
 if(req.method==='GET'&&P==='/api/payments')return send(res,200,Object.values(db.payments).filter(p=>p.mid===m.id&&!!p.test===!!req._t).sort((a,b)=>b.created-a.created).slice(0,200).map(p=>pub(view(p),1)));
 if(req.method==='POST'&&P==='/api/sms-hook'){if(req._t)return fail(res,400,'SMS auto-confirm works with the live key only');const t=String((await body(req)).text||'');
  if(!/credit|received|deposit/i.test(t))return send(res,200,{matched:null});
  const clean=t.replace(/(?:avl|avail\w*|total|closing)?\s*bal(?:ance)?[^0-9]{0,15}(?:rs\.?|inr|₹)?\s?[\d,]+(?:\.\d+)?/gi,'');
  const amts=[...clean.matchAll(/(?:rs\.?|inr|₹)\s?([\d,]+(?:\.\d{1,2})?)/gi)].map(x=>Math.round(parseFloat(x[1].replace(/,/g,''))*100)/100);
  const utr=(t.match(/\b\d{12}\b/)||[])[0];
  const man=Object.values(db.payments).filter(x=>x.mid===m.id&&!x.test&&x.mode==='manual'&&['created','submitted'].includes(view(x).status)).map(x=>x.pay_amount||x.amount);
  const open=Object.values(db.payments).filter(x=>x.mid===m.id&&!x.test&&x.mode!=='manual'&&['created','submitted'].includes(view(x).status)&&Date.now()-x.created<=(x.mode==='auto'?1e5:9e4)&&amts.includes(x.pay_amount||x.amount)&&!man.includes(x.pay_amount||x.amount));
  const p=(utr&&open.find(x=>x.utr===utr))||open[0];
  if(p&&utr&&Object.values(db.payments).some(x=>x.id!==p.id&&x.utr===utr&&x.status==='paid'))return send(res,200,{matched:null,reason:'duplicate utr'});
  if(p){if(utr)p.utr=utr;await markPaid(p);return send(res,200,{matched:p.id})}return send(res,200,{matched:null})}
 r=P.match(/^\/api\/payments\/([a-f0-9]{16})(\/(confirm|reject))?$/);
 if(r){const p=db.payments[r[1]];if(!mine(p,m)||!!p.test!==!!req._t)return fail(res,404,'Payment not found');view(p);
  if(!r[2]&&req.method==='GET')return send(res,200,pub(p,1));
  if(req.method==='POST'&&p.status==='submitted'){if(r[3]==='confirm')await markPaid(p);else{p.status='rejected';await save();hook('onRejected',p)}return send(res,200,pub(p))}
  return fail(res,409,'Payment is '+p.status)}
 fail(res,404,'Not found');
};

const guarded=(req,res)=>handler(req,res).catch(e=>{console.error('[kfspay]',e.message);if(!res.headersSent)fail(res,500,'Something went wrong');else res.end()});
// ---- admin-side helpers (called by server.js, never exposed over HTTP)
const first=()=>Object.values(db.merchants)[0]||null;
async function provision(name,upi){
 if(!ready)throw Object.assign(new Error('KFS Pay is starting up, try again'),{status:503});
 if(first())throw Object.assign(new Error('KFS Pay is already activated'),{status:409});
 name=String(name||'').trim();upi=String(upi||'').trim();
 if(!name||name.length>60)throw Object.assign(new Error('Enter a display name (max 60 characters).'),{status:400});
 if(!UPI.test(upi))throw Object.assign(new Error('That UPI ID looks invalid (example: name@okhdfc).'),{status:400});
 const tk='upk_test_'+rid(24),key='upk_live_'+rid(24),id=rid(6);
 db.merchants[id]={id,name,upi,webhook:'',keyHash:sha(key),testKeyHash:sha(tk),secret:'whs_'+rid(24)};await save();
 return{api_key:key,test_api_key:tk}}
async function rotateKey(){const m=first();if(!m)throw Object.assign(new Error('Activate KFS Pay first.'),{status:400});
 const key='upk_live_'+rid(24);m.keyHash=sha(key);await save();return key}
return{handler:guarded,init,provision,rotateKey,activated:()=>!!first(),isReady:()=>ready};
};

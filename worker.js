// Lunelle v1.4 API. Cloudflare Worker + D1 (binding: DB).

// Required secret: SETUP_TOKEN (one-time account setup). Optional: ALLOWED_ORIGIN.

// Passwords: PBKDF2-SHA256, 100000 iterations, per-user random salt.

const encoder = new TextEncoder();

const json = (data, status=200, extra={}) => new Response(JSON.stringify(data), {status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...extra}});

const err=(message,status=400)=>json({error:message},status);

const b64 = bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');

const rand=(n=32)=>b64(crypto.getRandomValues(new Uint8Array(n)));

const sha=async s=>b64(await crypto.subtle.digest('SHA-256',encoder.encode(s)));

async function hashPassword(password,salt){const base=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt:encoder.encode(salt),iterations:100000,hash:'SHA-256'},base,256));}

function safeEq(a,b){if(typeof a!=='string'||typeof b!=='string')return false;let x=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)x|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return x===0;}

const cookie='lunelle_session';

function getCookie(request){const str=request.headers.get('Cookie')||'';const part=str.split(';').map(x=>x.trim()).find(x=>x.startsWith(cookie+'='));return part?part.slice(cookie.length+1):null;}

const cookieOptions='Path=/; HttpOnly; Secure; SameSite=Strict';

function dateOk(s){if(typeof s!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(s))return false;const d=new Date(s+'T00:00:00Z');return !Number.isNaN(d.getTime())&&d.toISOString().slice(0,10)===s;}

const isStr=(s,n=2000)=>typeof s==='string'&&s.length<=n;

async function body(req){if(Number(req.headers.get('Content-Length')||0)>100000)return null;try{const txt=await req.text();if(txt.length>100000)return null;return JSON.parse(txt)}catch{return null}}

async function userFromSession(req,db){const token=getCookie(req);if(!token||!/^[-\w]{40,}$/.test(token))return null;return db.prepare('SELECT users.id, users.email FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at > ?').bind(await sha(token),new Date().toISOString()).first();}

async function createSession(db,id){const token=rand(32),expiry=new Date(Date.now()+30*86400000).toISOString();await db.prepare('INSERT INTO sessions (user_id,token_hash,expires_at) VALUES (?,?,?)').bind(id,await sha(token),expiry).run();return `${cookie}=${token}; Max-Age=${30*86400}; ${cookieOptions}`;}

async function auth(req,env,db,path){const method=req.method;

if(path==='/api/auth/setup'&&method==='POST'){

if(!env.SETUP_TOKEN)return err('初始化未启用',503);

const payload=await body(req);if(!payload)return err('请求格式错误');

if(!safeEq(req.headers.get('X-Setup-Token')||'',env.SETUP_TOKEN))return err('初始化凭据错误',403);

const email=String(payload.email||'').trim().toLowerCase(),password=payload.password;

if(!/^\S+@\S+\.\S+$/.test(email)||email.length>254||!isStr(password,256)||password.length<9)return err('请输入有效邮箱及至少9位密码');

if((await db.prepare('SELECT COUNT(*) AS n FROM users').first()).n>0)return err('账号已初始化，禁止再次创建',409);

const salt=rand(24),hash=await hashPassword(password,salt);

try{await db.prepare('INSERT INTO users (id,email,password_hash) VALUES (1,?,?)').bind(email,`pbkdf2$100000$${salt}$${hash}`).run();}catch{return err('账号创建失败或已存在',409)}

return json({ok:true,message:'账号初始化完成，请登录'},201);

}

if(path==='/api/auth/login'&&method==='POST'){

const payload=await body(req);if(!payload)return err('请求格式错误');

const email=String(payload.email||'').trim().toLowerCase(),password=payload.password;

if(email.length>254||!isStr(password,256))return err('账号或密码错误',401);

const identifier=await sha(email),now=Math.floor(Date.now()/1000);

const attempts=await db.prepare('SELECT attempts,window_start,locked_until FROM login_attempts WHERE identifier=?').bind(identifier).first();

if(attempts?.locked_until>now)return err('尝试次数过多，请稍后重试',429);

const user=await db.prepare('SELECT id,email,password_hash FROM users WHERE email=?').bind(email).first();

let valid=false;

if(user&&user.password_hash?.startsWith('pbkdf2$')){const [alg,it,salt,expected]=user.password_hash.split('$');if(it==='100000')valid=safeEq(await hashPassword(password,salt),expected);}

if(!valid){const within=attempts&&now-attempts.window_start<900;const count=within?attempts.attempts+1:1;await db.prepare('INSERT INTO login_attempts (identifier,attempts,window_start,locked_until) VALUES (?,?,?,?) ON CONFLICT(identifier) DO UPDATE SET attempts=excluded.attempts,window_start=excluded.window_start,locked_until=excluded.locked_until').bind(identifier,count,within?attempts.window_start:now,count>=5?now+900:0).run();return err('账号或密码错误',401)}

await db.prepare('DELETE FROM login_attempts WHERE identifier=?').bind(identifier).run();

const session=await createSession(db,user.id);return json({ok:true,email:user.email},200,{'Set-Cookie':session});

}

if(path==='/api/auth/me'&&method==='GET'){const user=await userFromSession(req,db);return user?json({authenticated:true,email:user.email}):err('未登录',401)}

if(path==='/api/auth/logout'&&method==='POST'){const token=getCookie(req);if(token)await db.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(token)).run();return json({ok:true},200,{'Set-Cookie':`${cookie}=; Max-Age=0; ${cookieOptions}`});}

return null;

}

async function route(req,env){const url=new URL(req.url),path=url.pathname,db=env.DB;if(!db)return err('数据库绑定缺失',503);

if(req.method==='OPTIONS')return new Response(null,{status:405});

if(path==='/api/health'&&req.method==='GET')return json({status:'ok',service:'lunelle-api',database:'configured'});

if(!['GET','POST','PUT','DELETE'].includes(req.method))return err('不支持的请求方法',405);

// Same-origin requests only; never reflect untrusted Origin or enable wildcard CORS.

const origin=req.headers.get('Origin');if(origin&&origin!==url.origin)return err('不允许跨站请求',403);

const a=await auth(req,env,db,path);if(a)return a;

if(!path.startsWith('/api/'))return err('未找到接口',404);

const user=await userFromSession(req,db);if(!user)return err('请先登录',401);

if(path==='/api/sync'&&req.method==='GET'){

const [periods,daily,settings]=await Promise.all([db.prepare('SELECT start_date,end_date FROM periods WHERE user_id=? ORDER BY start_date').bind(user.id).all(),db.prepare('SELECT record_date,mood,flow,symptoms,notes FROM daily_records WHERE user_id=?').bind(user.id).all(),db.prepare('SELECT cycle_length,period_length FROM cycle_settings WHERE user_id=?').bind(user.id).first()]);

return json({periods:periods.results.map(p=>({start:p.start_date,end:p.end_date})),daily:Object.fromEntries(daily.results.map(d=>[d.record_date,{mood:d.mood||'',flow:d.flow||'',symptoms:d.symptoms||'',notes:d.notes||''}])),cycle:settings?.cycle_length||29,length:settings?.period_length||7});

}

if(path==='/api/sync'&&req.method==='PUT'){

const p=await body(req);if(!p||!Array.isArray(p.periods)||p.periods.length>5000||!p.daily||typeof p.daily!=='object'||Array.isArray(p.daily)||Object.keys(p.daily).length>10000||!Number.isInteger(p.cycle)||p.cycle<15||p.cycle>60||!Number.isInteger(p.length)||p.length<1||p.length>15)return err('备份格式错误');

const periods=p.periods.map(x=>({start:x?.start,end:x?.end??null}));

if(periods.some(x=>!dateOk(x.start)||(x.end!==null&&(!dateOk(x.end)||x.end<x.start))))return err('经期日期不合法');

const sorted=[...periods].sort((a,b)=>a.start.localeCompare(b.start));for(let i=1;i<sorted.length;i++)if(sorted[i].start<=(sorted[i-1].end||'9999-12-31'))return err('经期日期重叠');

const daily=Object.entries(p.daily);if(daily.some(([date,d])=>!dateOk(date)||!d||typeof d!=='object'||['mood','flow','symptoms'].some(k=>!isStr(d[k]??'',200))||!isStr(d.notes??'',20000)))return err('每日记录格式错误');

// D1 batch executes statements transactionally. Client must confirm initial migration before PUT.

const statements=[db.prepare('DELETE FROM periods WHERE user_id=?').bind(user.id),db.prepare('DELETE FROM daily_records WHERE user_id=?').bind(user.id),db.prepare('DELETE FROM cycle_settings WHERE user_id=?').bind(user.id)];

for(const x of periods)statements.push(db.prepare('INSERT INTO periods (user_id,start_date,end_date) VALUES (?,?,?)').bind(user.id,x.start,x.end));

for(const [date,d] of daily)statements.push(db.prepare('INSERT INTO daily_records (user_id,record_date,mood,flow,symptoms,notes) VALUES (?,?,?,?,?,?)').bind(user.id,date,d.mood||'',d.flow||'',d.symptoms||'',d.notes||''));

statements.push(db.prepare('INSERT INTO cycle_settings (user_id,cycle_length,period_length) VALUES (?,?,?)').bind(user.id,p.cycle,p.length));

await db.batch(statements);return json({ok:true,periods:periods.length,daily:daily.length});

}

return err('未找到接口',404);

}

export default {async fetch(req,env){try{const path=new URL(req.url).pathname;if(path==='/import'&&req.method==='GET')

return new Response(`<!doctype html>

<html lang="zh-CN">

<meta charset="utf-8">

<meta name="viewport" content="width=device-width,initial-scale=1">

<title>Lunelle · 数据迁移</title>

<style>

body{font:16px system-ui;background:#f4f8fc;color:#354452;padding:24px;max-width:460px;margin:auto}

main{background:white;padding:24px;border-radius:20px}

input,button{display:block;width:100%;box-sizing:border-box;margin:16px 0;padding:12px}

button{border:0;border-radius:12px;background:#a9cce5;color:#263d50}

pre{white-space:pre-wrap;overflow-wrap:anywhere}

</style>

<main>

<h2>Lunelle · 导入备份</h2>

<p>选择手机中的 JSON 备份文件。导入前会检查云端数据，防止误覆盖。</p>

<input id="file" type="file" accept=".json,application/json">

<button id="import">检查并导入云端</button>

<pre id="result" role="status"></pre>

</main>

<script>

const result=document.getElementById('result');

document.getElementById('import').onclick=async()=>{

const file=document.getElementById('file').files[0];

if(!file){result.textContent='请先选择 JSON 文件';return}

try{

const data=JSON.parse(await file.text());

if(!Array.isArray(data.periods)||

!data.daily||typeof data.daily!=='object'||

!Number.isInteger(data.cycle)||

!Number.isInteger(data.length)){

throw Error('文件格式不正确');

}

const check=await fetch('/api/sync',{credentials:'same-origin'});

if(!check.ok)throw Error('请先在同一浏览器登录测试账号');

const cloud=await check.json();

if(cloud.periods.length||Object.keys(cloud.daily).length){

throw Error('云端已有记录，已停止导入以防覆盖');

}

if(!confirm('准备上传 '+data.periods.length+

' 条经期记录。确认已备份原文件并开始导入吗？'))return;

result.textContent='正在导入…';

const response=await fetch('/api/sync',{

method:'PUT',

credentials:'same-origin',

headers:{'Content-Type':'application/json'},

body:JSON.stringify(data)

});

const output=await response.json();

if(!response.ok)throw Error(output.error||'导入失败');

result.textContent='导入成功！经期 '+output.periods+

' 条，每日记录 '+output.daily+' 条。';

}catch(e){result.textContent='未完成导入：'+e.message}

};

</script>

</html>`,{

headers:{

'Content-Type':'text/html; charset=utf-8',

'Cache-Control':'no-store',

'X-Content-Type-Options':'nosniff'

}

});if(path==='/sync-test'&&req.method==='GET')

return new Response(`<!doctype html>

<html lang="zh-CN">

<meta charset="utf-8">

<meta name="viewport" content="width=device-width,initial-scale=1">

<title>Lunelle · 同步测试</title>

<style>

body{font:16px system-ui;background:#f4f8fc;color:#354452;padding:24px;max-width:460px;margin:auto}

main{background:white;padding:24px;border-radius:20px}

button{display:block;width:100%;padding:13px;margin:12px 0;border:0;border-radius:12px;background:#a9cce5;color:#263d50}

pre{white-space:pre-wrap;overflow-wrap:anywhere}

</style>

<main>

<h2>Lunelle · 云端同步测试</h2>

<p>仅测试云端数据库，不影响正式网站。</p>

<button id="write">① 写入虚拟数据</button>

<button id="read">② 读取云端数据</button>

<button id="clear">③ 清除测试数据</button>

<pre id="result"></pre>

</main>

<script>

const result=document.getElementById('result');

const sample={

periods:[{start:'2020-01-01',end:'2020-01-05'}],

daily:{},

cycle:29,

length:7

};

async function request(method,data){

result.textContent='正在处理…';

try{

const response=await fetch('/api/sync',{

method,

credentials:'same-origin',

headers:{'Content-Type':'application/json'},

...(data?{body:JSON.stringify(data)}:{})

});

const text=await response.text();

result.textContent='HTTP '+response.status+'\\n'+text;

}catch(e){result.textContent='请求失败：'+e.message}

}

document.getElementById('write').onclick=()=>request('PUT',sample);

document.getElementById('read').onclick=()=>request('GET');

document.getElementById('clear').onclick=()=>request('PUT',{

periods:[],daily:{},cycle:29,length:7

});

</script>

</html>`,{

headers:{

'Content-Type':'text/html; charset=utf-8',

'Cache-Control':'no-store',

'X-Content-Type-Options':'nosniff'

}

});if(path==='/login'&&req.method==='GET')return new Response(`<!doctype html>

<html lang="zh-CN">

<head>

<meta charset="utf-8">

<meta name="viewport" content="width=device-width,initial-scale=1">

<title>Lunelle · 登录</title>

<style>

body{font:16px system-ui;background:#f4f8fc;color:#354452;padding:24px;max-width:460px;margin:auto}

main{background:white;padding:24px;border-radius:20px}

label{display:block;margin:18px 0}

input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #b7ccdb;border-radius:10px;margin-top:6px}

button{width:100%;padding:13px;border:0;border-radius:12px;background:#a9cce5;color:#263d50}

#result{white-space:pre-wrap;overflow-wrap:anywhere}

</style>

</head>

<body>

<main>

<h2>Lunelle · 登录</h2>

<form id="form">

<label>邮箱<input name="email" type="email" autocomplete="email" required></label>

<label>密码<input name="password" type="password" autocomplete="current-password" required></label>

<button type="submit">登录</button>

</form>

<p id="result" role="status"></p>

</main>

<script>

document.getElementById('form').addEventListener('submit',async e=>{

e.preventDefault();

const f=e.currentTarget,r=document.getElementById('result');

r.textContent='正在登录…';

try{

const response=await fetch('/api/auth/login',{

method:'POST',

headers:{'Content-Type':'application/json'},

credentials:'same-origin',

body:JSON.stringify({email:f.elements.email.value,password:f.elements.password.value})

});

const data=await response.json();

if(response.ok){
  f.elements.password.value='';
  r.textContent='登录成功，正在返回 Lunelle…';
  window.location.replace('/');
}else{
  r.textContent=data.error||'登录失败';
}

}catch(error){r.textContent='网络请求失败'}

});

</script>

</body>

</html>`,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});if(path==='/setup'&&req.method==='GET')return new Response("<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Lunelle 测试账号初始化</title><style>body{font:16px system-ui;background:#f4f8fc;color:#354452;padding:24px;max-width:460px;margin:auto}main{background:white;padding:24px;border-radius:20px}label{display:block;margin:18px 0}input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #b7ccdb;border-radius:10px;margin-top:6px}button{width:100%;padding:13px;border:0;border-radius:12px;background:#a9cce5;color:#263d50}#result{white-space:pre-wrap;overflow-wrap:anywhere}</style><main><h2>Lunelle · 首次创建账号</h2><p>仅用于测试环境。密钥和密码不会保存在网页中。</p><form id=\"form\"><label>邮箱<input name=\"email\" type=\"email\" autocomplete=\"email\" required></label><label>新登录密码（至少9位）<input name=\"password\" type=\"password\" minlength=\"9\" autocomplete=\"new-password\" required></label><label>SETUP_TOKEN 初始化密钥<input name=\"token\" type=\"password\" autocomplete=\"off\" required></label><button>创建账号</button></form><p id=\"result\" role=\"status\"></p></main><script>document.getElementById('form').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,r=document.getElementById('result'),b=f.querySelector('button');b.disabled=true;r.textContent='正在提交…';try{const response=await fetch('/api/auth/setup',{method:'POST',headers:{'Content-Type':'application/json','X-Setup-Token':f.elements.token.value},body:JSON.stringify({email:f.elements.email.value,password:f.elements.password.value}),credentials:'same-origin'});const data=await response.json();r.textContent=response.status+' · '+(data.message||data.error||'未知结果');if(response.ok)f.reset()}catch(err){r.textContent='网络请求失败，请稍后重试'}finally{b.disabled=false}})</script></html>",{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"}});if(!path.startsWith('/api/'))return env.ASSETS?env.ASSETS.fetch(req):err('静态资源未配置',503);return await route(req,env)}catch(e){

console.error('Lunelle API error:', e?.stack || String(e));

return err('服务器暂时无法处理请求',500);

}}};

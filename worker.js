const enc=new TextEncoder();
const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
async function signature(secret,value){const k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(value))),x=>x.toString(16).padStart(2,'0')).join('')}
function equal(a,b){if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
async function authorized(req,env){if(!env.ADMIN_PASSWORD)return false;const token=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)sm_session=([^;]+)/)?.[1]||'';const [exp,nonce,sig]=token.split('.');return !!sig&&Number(exp)>Date.now()&&equal(sig,await signature(env.ADMIN_PASSWORD,exp+'.'+nonce))}
export default {async fetch(req,env){const u=new URL(req.url),p=u.pathname;
if(p==='/api/health'){try{await env.DB.prepare('SELECT 1').first();return json({database:'ok',adminConfigured:!!env.ADMIN_PASSWORD})}catch{return json({database:'unavailable'},503)}}
if(!p.startsWith('/api/admin/'))return env.ASSETS.fetch(req);
try{
if(req.method!=='GET'&&req.headers.get('Origin')!==u.origin)return json({error:'Origem inválida'},403);
if(p==='/api/admin/login'&&req.method==='POST'){if(!env.ADMIN_PASSWORD)return json({error:'Senha não configurada'},503);const b=await req.json();if(typeof b.password!=='string'||b.password.length>512||!equal(await signature(env.ADMIN_PASSWORD,b.password),await signature(env.ADMIN_PASSWORD,env.ADMIN_PASSWORD)))return json({error:'Senha inválida'},401);const v=(Date.now()+28800000)+'.'+crypto.randomUUID();return new Response(JSON.stringify({ok:true}),{headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':'sm_session='+v+'.'+await signature(env.ADMIN_PASSWORD,v)+'; Path=/api/admin/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800'}})}
if(!await authorized(req,env))return json({error:'Entre com sua senha'},401);
if(p==='/api/admin/logout'&&req.method==='POST')return new Response('{}',{headers:{'Content-Type':'application/json','Set-Cookie':'sm_session=; Path=/api/admin/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'}});
if(p==='/api/admin/products'&&req.method==='GET')return json((await env.DB.prepare('SELECT * FROM products ORDER BY id DESC').all()).results);
if(p==='/api/admin/products'&&req.method==='POST'){const b=await req.json();const name=String(b.name||'').trim(),category=String(b.category||''),price=Number(b.price),stock=Number(b.stock);if(!name||name.length>200||!['Brincos','Anéis','Colares','Pulseiras','Tornozeleiras','Conjuntos'].includes(category)||!Number.isFinite(price)||price<0||!Number.isInteger(stock)||stock<0)return json({error:'Confira os campos'},400);
const result=await env.DB.batch([env.DB.prepare('UPDATE reference_counter SET last_number=MAX(last_number,COALESCE((SELECT MAX(CAST(substr(reference,4) AS INTEGER)) FROM products),10509))+1 WHERE id=1'),env.DB.prepare("INSERT INTO products(reference,name,category,price,stock,description,plating,visible) SELECT 'SM-'||last_number,?,?,?,?,?,?,0 FROM reference_counter WHERE id=1 RETURNING reference").bind(name,category,price,stock,String(b.description||'').slice(0,3000),String(b.plating||'').slice(0,100))]);return json({reference:result[1].results[0].reference},201)}
return json({error:'Rota inexistente'},404)
}catch{return json({error:'Falha no servidor'},500)}}};

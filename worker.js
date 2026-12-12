export default { async fetch(request, env) {
 const url = new URL(request.url);
 if (url.pathname === '/api/health') {
  try { await env.DB.prepare('SELECT 1').first(); return Response.json({database:'ok',adminConfigured: Boolean(env.ADMIN_PASSWORD)}, {headers:{'Cache-Control':'no-store'}}); }
  catch { return Response.json({database:'unavailable'}, {status:503}); }
 }
 return env.ASSETS.fetch(request);
} };

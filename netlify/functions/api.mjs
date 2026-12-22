import { getStore } from "@netlify/blobs";
import { analyzeDevices, summarize } from "./sentry.mjs";
import { requestLogin, verifyLoginToken } from "./auth.mjs";
export default async (req) => {
 const store=getStore("deviceknight"); const url=new URL(req.url);
 if(req.method==="GET"){const code=url.searchParams.get("code"); const data=await store.get(code,{type:"json"}); if(data&&Array.isArray(data.devices)){data.devices=analyzeDevices(data.devices); data.sentry=summarize(data.devices)} return Response.json(data||{error:"not found"},{status:data?200:404})}
 const body=await req.json();
 if(body.action==="register"){const code="DK-"+Math.random().toString(36).slice(2,6).toUpperCase()+"-"+Math.random().toString(36).slice(2,6).toUpperCase();
  const rec={code,email:body.email,home:body.home,created:new Date().toISOString(),devices:[],scanRequested:true};
  await store.setJSON(code,rec); return Response.json(rec)}
 if(body.action==="upload"){const rec=await store.get(body.code,{type:"json"}); if(!rec) return Response.json({error:"bad code"},{status:404});
  rec.devices=analyzeDevices(body.inventory.devices||body.inventory||[]); rec.sentry=summarize(rec.devices); rec.updated=new Date().toISOString(); rec.scanRequested=false; await store.setJSON(body.code,rec); return Response.json({ok:true,count:rec.devices.length})}
 if(body.action==="scan"){const rec=await store.get(body.code,{type:"json"}); if(!rec) return Response.json({error:"bad code"},{status:404});
  rec.scanRequested=true; await store.setJSON(body.code,rec); return Response.json(rec)}
 if(body.action==="update-request"){const rec=await store.get(body.code,{type:"json"}); if(!rec) return Response.json({error:"bad code"},{status:404});
  rec.updateRequests=rec.updateRequests||[]; const r={device:String(body.device||"Device").slice(0,120),requested:new Date().toISOString(),status:"queued"};
  rec.updateRequests.push(r); await store.setJSON(body.code,rec); return Response.json({ok:true,request:r})}
 if(body.action==="login-request"){return Response.json(await requestLogin(store,body.email))}
 if(body.action==="login-verify"){const homeCode=await verifyLoginToken(store,body.token); if(!homeCode) return Response.json({error:"link expired or already used"},{status:401});
  const rec=await store.get(homeCode,{type:"json"}); if(!rec) return Response.json({error:"not found"},{status:404});
  if(Array.isArray(rec.devices)){rec.devices=analyzeDevices(rec.devices); rec.sentry=summarize(rec.devices)} return Response.json(rec)}
 return Response.json({error:"bad action"},{status:400})
};

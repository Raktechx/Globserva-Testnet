export async function onRequest(context){
 const {request,env}=context; const url=new URL(request.url);
 const cors={"Access-Control-Allow-Origin":"https://globserva-testnet.pages.dev","Access-Control-Allow-Methods":"GET,POST,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization","Content-Type":"application/json","Cache-Control":"no-store"};
 if(request.method==="OPTIONS")return new Response(null,{headers:cors});
 const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:cors});
 if(!env.DB)return json({ok:false,error:"database_binding_pending"},503);
 try{
  const body=request.method==="POST"?await request.json().catch(()=>({})):{};
  if(url.searchParams.get("action")==="sellers"){
   const id=crypto.randomUUID();
   await env.DB.prepare("INSERT INTO sellers(id,pi_username,name,country,city,category,auto_quote_pi,eta_minutes,bond_pi,status) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(id,String(body.piUsername||"").slice(0,60),String(body.name||"Seller").slice(0,80),String(body.country||"India"),String(body.city||"").slice(0,60),String(body.category||"Products"),Math.min(0.1,Math.max(0.001,Number(body.price)||0.02)),Math.min(10080,Math.max(1,Number(body.eta)||15)),0.1,"pending").run();
   return json({ok:true,sellerId:id,status:"pending_verification"});
  }
  if(url.searchParams.get("action")==="requests"){
   const id=crypto.randomUUID();const country=String(body.country||"India"),category=String(body.category||"Products");
   await env.DB.prepare("INSERT INTO requests(id,buyer,title,details,country,category,provider,quantity) VALUES(?,?,?,?,?,?,?,?)").bind(id,String(body.buyer||"").slice(0,60),String(body.title||"Request").slice(0,120),String(body.details||"").slice(0,500),country,category,String(body.provider||"").slice(0,80),Math.min(100,Math.max(1,Number(body.quantity)||1))).run();
   const rows=await env.DB.prepare("SELECT id,name,country,category,auto_quote_pi,eta_minutes,bond_pi,completed FROM sellers WHERE country=? AND status='active' ORDER BY auto_quote_pi ASC,eta_minutes ASC LIMIT 10").bind(country).all();
   const quotes=(rows.results||[]).map((s,i)=>({id:s.id,agent:s.name,rating:s.completed?String(s.completed)+" orders":"New seller",completed:s.completed,bondPi:s.bond_pi,piAmount:s.auto_quote_pi,etaMinutes:s.eta_minutes,label:i===0?"Best price":i===1?"Best value":"More choice"}));
   return json({ok:true,requestId:id,quotes});
  }
  return json({ok:true,service:"Globserva market"});
 }catch(e){return json({ok:false,error:"market_error"},500)}
}

// D1 binding DB

// Globserva backend (Netlify Function). PI_API_KEY must be set in Netlify env, never in code.
const json=(s,b)=>({statusCode:s,headers:{"Content-Type":"application/json","Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Allow-Methods":"POST,OPTIONS"},body:JSON.stringify(b)});
async function pi(path,opts={}){const key=process.env.PI_API_KEY||process.env.APIKEYPI;if(!key)return{ok:false,error:"PI_API_KEY not set in Netlify environment"};const r=await fetch("https://api.minepi.com/v2"+path,{...opts,headers:{"Authorization":"Key "+key,"Content-Type":"application/json",...(opts.headers||{})}});const t=await r.text();let d;try{d=JSON.parse(t)}catch{d={raw:t}}return{ok:r.ok,status:r.status,data:d}}
exports.handler=async(event)=>{if(event.httpMethod==="OPTIONS")return json(200,{ok:true});if(event.httpMethod!=="POST")return json(405,{ok:false});let body={};try{body=JSON.parse(event.body||"{}")}catch{}const path=event.path.replace("/.netlify/functions/api","").replace("/api","");
 if(path==="/verify"){const auth=event.headers.authorization||"";if(!auth.startsWith("Bearer "))return json(200,{ok:false,error:"missing token"});const r=await fetch("https://api.minepi.com/v2/me",{headers:{Authorization:auth}});return json(200,{ok:r.ok})}
 if(path==="/payments/approve"){const r=await pi(`/payments/${body.paymentId}/approve`,{method:"POST"});return json(200,r)}
 if(path==="/payments/complete"){const r=await pi(`/payments/${body.paymentId}/complete`,{method:"POST",body:JSON.stringify({txid:body.txid})});return json(200,r)}
 if(path==="/orders"){return json(200,{ok:true,orderId:"ord-"+Date.now(),quotes:[]})}
 if(path==="/agents"){return json(200,{ok:true,waitlist:true})}
 return json(404,{ok:false,error:"not found"})};

export async function onRequest(context){
 const {request,env}=context;const url=new URL(request.url);
 const cors={"Access-Control-Allow-Origin":"https://globserva-testnet.pages.dev","Access-Control-Allow-Methods":"POST,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization","Content-Type":"application/json","Cache-Control":"no-store"};
 if(request.method==="OPTIONS")return new Response(null,{headers:cors});
 const json=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:cors});
 if(request.method!=="POST")return json({ok:false,error:"method"},405);
 const key=env.PI_API_KEY||env.APIKEYPI; if(!key)return json({ok:false,error:"pi_api_key_pending"},503);
 const auth=request.headers.get("authorization")||""; const token=auth.replace(/^Bearer\s+/i,"");
 if(!token)return json({ok:false,error:"pi_login_required"},401);
 const me=await fetch("https://api.minepi.com/v2/me",{headers:{Authorization:"Bearer "+token}});
 if(!me.ok)return json({ok:false,error:"pi_login_invalid"},401);
 const body=await request.json().catch(()=>({})); const action=url.searchParams.get("action");
 if(action==="verify")return json({ok:true});
 const paymentId=String(body.paymentId||""); if(!/^[A-Za-z0-9_-]{8,128}$/.test(paymentId))return json({ok:false,error:"bad_payment"},400);
 const headers={Authorization:"Key "+key,"Content-Type":"application/json"};
 const get=await fetch("https://api.minepi.com/v2/payments/"+encodeURIComponent(paymentId),{headers});
 if(!get.ok)return json({ok:false,error:"payment_not_found"},404);
 const payment=await get.json();
 if(!(Number(payment.amount)>0))return json({ok:false,error:"bad_amount"},400);
 if(action==="approve"){
  const r=await fetch("https://api.minepi.com/v2/payments/"+encodeURIComponent(paymentId)+"/approve",{method:"POST",headers});
  return json({ok:r.ok},r.ok?200:502);
 }
 if(action==="complete"){
  const txid=String(body.txid||""); if(!/^[A-Za-z0-9_-]{8,256}$/.test(txid))return json({ok:false,error:"bad_txid"},400);
  const r=await fetch("https://api.minepi.com/v2/payments/"+encodeURIComponent(paymentId)+"/complete",{method:"POST",headers,body:JSON.stringify({txid})});
  return json({ok:r.ok},r.ok?200:502);
 }
 return json({ok:false,error:"bad_action"},400);
}

// Cloudflare secret active

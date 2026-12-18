const ldScan=__COPY__;
const scanBtn=document.getElementById("scan");
const layer=document.getElementById("scan-layer");
const video=document.getElementById("scan-video");
const note=document.getElementById("scan-note");
const status=document.getElementById("scan-status");
const closeBtn=document.getElementById("scan-close");
const canvas=document.createElement("canvas");
let stream=null;
let timer=0;
let busy=false;
let last=0;
function stopScan(){
  cancelAnimationFrame(timer);
  timer=0;
  busy=false;
  if(stream){stream.getTracks().forEach((track)=>track.stop());stream=null;}
  video.srcObject=null;
  layer.hidden=true;
}
function ticketFrom(text){
  let url;
  try{url=new URL(String(text||"").trim());}catch(error){return "";}
  if(url.protocol!=="https:"||url.pathname!=="/")return "";
  const token=url.searchParams.get("t")||"";
  return /^[A-Za-z0-9_-]{20,128}$/.test(token)?token:"";
}
async function readCode(detector){
  if(detector){
    const found=await detector.detect(video);
    return found.length?(found[0].rawValue||""):"";
  }
  if(typeof jsQR!=="function"||video.readyState<2)return "";
  const width=video.videoWidth;
  const height=video.videoHeight;
  if(!width||!height)return "";
  const scale=Math.min(1,480/Math.max(width,height));
  canvas.width=Math.max(1,Math.round(width*scale));
  canvas.height=Math.max(1,Math.round(height*scale));
  const ctx=canvas.getContext("2d",{willReadFrequently:true});
  ctx.drawImage(video,0,0,canvas.width,canvas.height);
  const image=ctx.getImageData(0,0,canvas.width,canvas.height);
  const code=jsQR(image.data,image.width,image.height,{inversionAttempts:"dontInvert"});
  return code&&code.data?code.data:"";
}
async function loop(detector){
  if(layer.hidden)return;
  const now=performance.now();
  if(!busy&&now-last>180){
    last=now;
    busy=true;
    try{
      const text=await readCode(detector);
      const token=text?ticketFrom(text):"";
      if(token){
        stopScan();
        location.replace("/?t="+encodeURIComponent(token));
        return;
      }
      if(text)note.textContent=ldScan.bad;
    }catch(error){
    }finally{busy=false;}
  }
  timer=requestAnimationFrame(()=>loop(detector));
}
async function detectorFor(){
  if(!("BarcodeDetector" in window))return null;
  try{
    const formats=await BarcodeDetector.getSupportedFormats();
    if(!formats.includes("qr_code"))return null;
    return new BarcodeDetector({formats:["qr_code"]});
  }catch(error){return null;}
}
scanBtn.onclick=async()=>{
  status.textContent="";
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){
    status.textContent=ldScan.missing;
    return;
  }
  layer.hidden=false;
  note.textContent=ldScan.hint;
  try{
    stream=await navigator.mediaDevices.getUserMedia({audio:false,video:{facingMode:{ideal:"environment"}}});
  }catch(error){
    note.textContent=ldScan.denied;
    return;
  }
  video.srcObject=stream;
  video.muted=true;
  video.playsInline=true;
  try{await video.play();}
  catch(error){
    stopScan();
    status.textContent=ldScan.denied;
    return;
  }
  const detector=await detectorFor();
  if(!detector&&typeof jsQR!=="function"){
    stopScan();
    status.textContent=ldScan.missing;
    return;
  }
  loop(detector);
};
closeBtn.onclick=stopScan;
document.addEventListener("visibilitychange",()=>{if(document.hidden)stopScan();});

// Input validation + allowlists (S05/S07). Device metadata is untrusted.
export const LIMITS = { bodyBytes: 262144, devices: 500, str: 200, email: 254, home: 80, ports: 64, evidence: 10 };
const DEVICE_STRINGS = ["name","friendly_name","hostname","device_type","type","manufacturer","vendor","model","serial","serialNumber","mac","ip","address","firmware","firmwareVersion","first_seen","last_seen"];
export const PROBE_SOURCES = ["ssdp","mdns","roku-ecp","samsung-tv","onvif","http-description","snmp"];
export class BadInput extends Error { constructor(msg, status=400){ super(msg); this.status=status; } }
export const cleanStr = (v, max=LIMITS.str) => typeof v === "string" ? v.slice(0, max) : undefined;
export function validEmail(v){ return typeof v==="string" && v.length<=LIMITS.email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim()); }
export function validateRegister(b){
  if(!b || typeof b!=="object" || Array.isArray(b)) throw new BadInput("invalid request");
  if(!validEmail(b.email)) throw new BadInput("valid email required");
  const home = typeof b.home==="string" ? b.home.trim() : "";
  if(!home || home.length>LIMITS.home) throw new BadInput("home name required");
  // Password is validated/hashed in password.mjs; never trimmed (spaces
  // can be part of a passphrase) and never stored in plain text.
  return { email: b.email.trim().toLowerCase(), home, password: b.password };
}
export function sanitizeDevice(d){
  if(!d || typeof d!=="object" || Array.isArray(d)) throw new BadInput("invalid device record");
  const out={};
  for(const k of DEVICE_STRINGS){ const v=cleanStr(d[k]); if(v!==undefined && v!=="") out[k]=v; }
  const ports = d.open_ports ?? d.openPorts;
  if(ports!==undefined){
    if(!Array.isArray(ports) || ports.length>LIMITS.ports) throw new BadInput("invalid ports");
    out.open_ports=[...new Set(ports.map(Number).filter(p=>Number.isInteger(p)&&p>=0&&p<=65535))];
  }
  if(Array.isArray(d.evidence)) out.evidence=d.evidence.slice(0,LIMITS.evidence).map(v=>cleanStr(String(v))).filter(Boolean);
  // Forced firmware probe provenance: allowlisted source labels only.
  const probeRaw = d.probe_sources ?? d.probeSources;
  if(probeRaw!==undefined){
    if(!Array.isArray(probeRaw) || probeRaw.length>PROBE_SOURCES.length) throw new BadInput("invalid probe sources");
    out.probe_sources=[...new Set(probeRaw.map(String).filter(x=>PROBE_SOURCES.includes(x)))];
  }
  const fwSource = d.firmware_source ?? d.firmwareSource;
  if(fwSource!==undefined && fwSource!==""){
    if(!PROBE_SOURCES.includes(String(fwSource))) throw new BadInput("invalid firmware source");
    out.firmware_source=String(fwSource);
  }
  for(const k of ["bytes_in","bytes_out","traffic_window_seconds"]){
    if(d[k]!==undefined){ const n=Number(d[k]); if(!Number.isFinite(n)||n<0||n>1e15) throw new BadInput("invalid traffic value"); out[k]=n; }
  }
  if(d.traffic && typeof d.traffic==="object"){
    const t={}; for(const k of ["bytes_in","bytes_out","window_seconds","window"]){ if(d.traffic[k]!==undefined){ const n=Number(d.traffic[k]); if(Number.isFinite(n)&&n>=0&&n<=1e15) t[k]=n; } }
    if(Object.keys(t).length) out.traffic=t;
  }
  return out;
}
export function validateInventory(inv){
  const list = Array.isArray(inv) ? inv : inv?.devices;
  if(!Array.isArray(list)) throw new BadInput("inventory devices required");
  if(list.length>LIMITS.devices) throw new BadInput("too many devices",413);
  return list.map(sanitizeDevice);
}
export function publicRecord(rec, analyze, summarize){
  const devices = analyze((rec.devices||[]).map(d=>{ try{return sanitizeDevice(d)}catch{return{}} }));
  return { code: rec.code, home: rec.home, created: rec.created, updated: rec.updated||null,
    verified: rec.verified === true,
    // Boolean only — password hash/salt/params are never public/exported.
    hasPassword: Boolean(rec.passwordHash && rec.passwordSalt),
    pendingVerification: Boolean(rec.verificationRequired && !rec.verified),
    scanRequested: Boolean(rec.scanRequested), devices, sentry: summarize(devices),
    updateRequests: (rec.updateRequests||[]).slice(-50) };
}

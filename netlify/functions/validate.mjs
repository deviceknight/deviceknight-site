// Input validation + allowlists (S05/S07). Device metadata is untrusted.
export const LIMITS = { bodyBytes: 262144, devices: 500, str: 200, email: 254, home: 80, ports: 64, evidence: 10 };
const DEVICE_STRINGS = ["name","friendly_name","hostname","device_type","type","manufacturer","vendor","model","serial","serialNumber","mac","ip","address","firmware","firmwareVersion","first_seen","last_seen"];
export const PROBE_SOURCES = ["ssdp","mdns","roku-ecp","samsung-tv","onvif","http-description","snmp"];
export class BadInput extends Error { constructor(msg, status=400){ super(msg); this.status=status; } }
// Control characters (C0 + DEL + C1) never survive into stored strings:
// they corrupt logs/terminals and can smuggle terminal escapes into any
// downstream rendering. Stripped, not rejected, so one bad field from a
// scanner does not lose the whole device.
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
export const cleanStr = (v, max=LIMITS.str) =>
  typeof v === "string" ? v.replace(CONTROL_RE, "").slice(0, max) : undefined;

// MAC: colon/dash/dot separated or bare hex, 6 octets (EUI-48) or 8
// (EUI-64). Format is preserved verbatim when valid — identity code
// normalizes for comparison, and rewriting the format would break
// matching against scanner-reported values.
export function isValidMac(v){
  if(typeof v !== "string") return false;
  const s = v.trim();
  return /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s) ||
    /^([0-9a-f]{2}[:-]){7}[0-9a-f]{2}$/i.test(s) ||
    /^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$/i.test(s) ||
    /^[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{16}$/i.test(s);
}
const isValidIpv4 = (s) => {
  const parts = s.split(".");
  return parts.length === 4 && parts.every((p) =>
    /^\d{1,3}$/.test(p) && Number(p) <= 255 &&
    (p === "0" || !p.startsWith("0"))); // no octal-ambiguous leading zeros
};
const isValidIpv6 = (s) => {
  if(!s.includes(":")) return false;
  let rest = s;
  // Optional embedded IPv4 tail (e.g. ::ffff:192.168.1.1) counts as 2 groups.
  let groups = 0;
  const lastColon = rest.lastIndexOf(":");
  const tail = rest.slice(lastColon + 1);
  if(tail.includes(".")){
    if(!isValidIpv4(tail)) return false;
    rest = rest.slice(0, lastColon + 1) + "0";
    groups = 1; // the placeholder group + embedded v4 = 2 groups total
  }
  const halves = rest.split("::");
  if(halves.length > 2) return false;
  const count = (part) => part === "" ? 0 :
    part.split(":").every((g) => /^[0-9a-f]{1,4}$/i.test(g)) ? part.split(":").length : -1;
  const left = count(halves[0]);
  const right = halves.length === 2 ? count(halves[1]) : 0;
  if(left < 0 || right < 0) return false;
  const total = left + right + groups;
  // "::" must compress at least one group; without it exactly 8 groups.
  return halves.length === 2 ? total < 8 : total === 8;
};
export function isValidIp(v){
  if(typeof v !== "string") return false;
  const s = v.trim();
  return isValidIpv4(s) || isValidIpv6(s);
}

// Email: reject markup/quote/bracket/control characters outright (an
// address like <script>@x.com is never a real mailbox and must not be
// stored or reflected). Local part per RFC 5322 atext + dots; domain
// labels alnum/hyphen, final label at least 2 letters.
export function validEmail(v){
  if(typeof v !== "string") return false;
  const s = v.trim();
  if(!s || s.length > LIMITS.email) return false;
  const at = s.lastIndexOf("@");
  if(at <= 0 || at !== s.indexOf("@")) return false;
  const local = s.slice(0, at), domain = s.slice(at + 1);
  if(local.length > 64 || !/^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+$/.test(local)) return false;
  if(local.startsWith(".") || local.endsWith(".") || local.includes("..")) return false;
  const labels = domain.split(".");
  if(labels.length < 2) return false;
  if(!labels.every((l) => /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/.test(l))) return false;
  return /^[A-Za-z]{2,}$/.test(labels.at(-1));
}
export function validateRegister(b){
  if(!b || typeof b!=="object" || Array.isArray(b)) throw new BadInput("invalid request");
  if(!validEmail(b.email)) throw new BadInput("valid email required");
  const home = cleanStr(typeof b.home==="string" ? b.home.trim() : "", LIMITS.home + 1) || "";
  if(!home.trim() || home.length>LIMITS.home) throw new BadInput("home name required");
  // Password is validated/hashed in password.mjs; never trimmed (spaces
  // can be part of a passphrase) and never stored in plain text.
  return { email: b.email.trim().toLowerCase(), home: home.trim(), password: b.password };
}
export function sanitizeDevice(d){
  if(!d || typeof d!=="object" || Array.isArray(d)) throw new BadInput("invalid device record");
  const out={};
  for(const k of DEVICE_STRINGS){
    const v=cleanStr(d[k]);
    if(v===undefined || v==="") continue;
    // Identity fields: a malformed MAC/IP is dropped, never stored
    // verbatim — but the device itself is kept, so one bad field from
    // a scanner (or a legacy stored record) does not lose the device.
    if(k==="mac"){ if(isValidMac(v)) out[k]=v.trim(); continue; }
    if(k==="ip" || k==="address"){ if(isValidIp(v)) out[k]=v.trim(); continue; }
    out[k]=v;
  }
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
// Duplicate MACs in one inventory are one device reported twice (two
// probes, mesh + router views). Merge into a single record: first
// record wins per field, later records fill gaps, ports/evidence/
// probe sources union. Devices with no valid MAC are never merged —
// they have no reliable identity to merge on.
const macKey = (d) => d?.mac ? String(d.mac).toLowerCase().replace(/[^0-9a-f]/g, "") : "";
export function dedupeDevices(list){
  const byMac = new Map();
  const out = [];
  for(const d of list || []){
    const key = macKey(d);
    if(!key || !byMac.has(key)){
      if(key) byMac.set(key, d);
      out.push(d);
      continue;
    }
    const first = byMac.get(key);
    for(const [k, v] of Object.entries(d)){
      if(k === "open_ports" || k === "evidence" || k === "probe_sources"){
        const union = [...new Set([...(first[k] || []), ...(v || [])])];
        first[k] = k === "evidence" ? union.slice(0, LIMITS.evidence) : union;
      } else if(first[k] === undefined || first[k] === ""){
        first[k] = v;
      }
    }
  }
  return out;
}
export function validateInventory(inv){
  const list = Array.isArray(inv) ? inv : inv?.devices;
  if(!Array.isArray(list)) throw new BadInput("inventory devices required");
  if(list.length>LIMITS.devices) throw new BadInput("too many devices",413);
  return dedupeDevices(list.map(sanitizeDevice));
}
export function publicRecord(rec, analyze, summarize){
  const devices = analyze(dedupeDevices(
    (rec.devices||[]).map(d=>{ try{return sanitizeDevice(d)}catch{return{}} })));
  return { code: rec.code, home: rec.home, created: rec.created, updated: rec.updated||null,
    verified: rec.verified === true,
    // Boolean only — password hash/salt/params are never public/exported.
    hasPassword: Boolean(rec.passwordHash && rec.passwordSalt),
    pendingVerification: Boolean(rec.verificationRequired && !rec.verified),
    scanRequested: Boolean(rec.scanRequested), devices, sentry: summarize(devices),
    updateRequests: (rec.updateRequests||[]).slice(-50) };
}

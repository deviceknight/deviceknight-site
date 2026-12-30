// DeviceKnight Sentry v0.1 (JS port of deviceknight_sentry.py).
// Flags known-risk patterns, exposed services, and unusual traffic volumes.
// It does NOT confirm malware, a breach, or a keylogger. Wording stays
// "worth a look", never "infected". Seed rules are generic patterns, not
// specific CVE claims; shape is ready for a CVE/CISA KEV feed later.
import { enrichIdentity } from "./identify.mjs";
const RANK = { green: 0, orange: 1, red: 2 };
const RISKY_PORTS = {
  23: ["red", "Telnet is open — an old, unencrypted remote-control door that attackers scan for first, often with default passwords.", "Turn Telnet off; use the maker's app or HTTPS instead."],
  21: ["orange", "FTP is open — old-style file transfer that sends passwords unencrypted.", "Turn FTP off unless you actively use it; prefer SFTP/HTTPS."],
  445: ["orange", "SMB file sharing is open. Normal between your own computers, risky if this device is old or unpatched.", "Keep this device updated and password-protected; never expose SMB to the internet."],
  3389: ["orange", "Remote Desktop is open — a favorite target for password guessing.", "Use a strong unique password, keep it updated, and don't expose it to the internet."],
  1900: ["orange", "UPnP is answering — it can let devices open holes in your router firewall without asking you.", "Turn UPnP off on the router unless something you use needs it."],
  80: ["orange", "An unencrypted HTTP admin/service page is open.", "Prefer the HTTPS version if offered; set a strong admin password."],
  8080: ["orange", "An unencrypted HTTP admin/service page is open (8080).", "Prefer the HTTPS version if offered; set a strong admin password."],
  554: ["orange", "Camera video stream (RTSP) is open on the network.", "Make sure the camera has a strong unique password and current firmware."],
};
const SEED_RULES = [
  { id: "seed-end-of-life-marker", severity: "red", text: /end[- ]of[- ]life|unsupported|discontinued|no longer supported/i,
    summary: "This device appears to be end-of-life: the maker no longer ships security fixes, so new holes stay open.",
    action: "Plan to replace it, or isolate it from the rest of the network." },
  { id: "seed-legacy-camera-dvr", severity: "orange", type: /camera|doorbell|dvr|nvr/i, portsAny: [23, 554],
    summary: "Cameras/DVRs with old-style remote access are a classic botnet target and often ship with default passwords.",
    action: "Change the admin password, update firmware, and turn off remote access you don't use." },
  { id: "seed-router-admin-http", severity: "orange", type: /router|network gear/i, portsAny: [80, 8080],
    summary: "Router admin page is reachable over unencrypted HTTP on the local network.",
    action: "Use the HTTPS admin page if offered, set a strong admin password, and keep router firmware current." },
  { id: "seed-nas-file-sharing", severity: "orange", type: /nas|storage/i, portsAny: [445, 21],
    summary: "Storage device exposing file sharing; NAS boxes are a frequent ransomware target when left unpatched.",
    action: "Keep NAS firmware current, require strong unique passwords, and keep an offline backup." },
];
const finding = (severity, code, reason, action = "") => ({ severity, code, reason, action, source: "sentry" });
const mbps = (bps) => `${(bps * 8 / 1_000_000).toFixed(1)} Mbps`;
function trafficRates(rec) {
  const t = rec.traffic || {};
  const bytesIn = rec.bytes_in ?? t.bytes_in, bytesOut = rec.bytes_out ?? t.bytes_out;
  const window = Number(rec.traffic_window_seconds ?? t.window_seconds ?? t.window ?? 0);
  if ((bytesIn == null && bytesOut == null) || !(window > 0)) return null;
  return [Number(bytesIn || 0) / window, Number(bytesOut || 0) / window];
}
export function analyzeDevices(devices) {
  const records = (Array.isArray(devices) ? devices : []).map((d) => enrichIdentity(d || {}));
  const rates = records.map(trafficRates);
  const totals = rates.filter(Boolean).map(([a, b]) => a + b).sort((a, b) => a - b);
  const median = totals.length >= 3 ? totals[Math.floor(totals.length / 2)] : null;
  return records.map((rec, i) => {
    const findings = [];
    const ports = new Set((rec.open_ports || rec.openPorts || []).map(Number).filter(Number.isFinite));
    const type = String(rec.device_type || rec.type || "").trim();
    if (!type || type.toLowerCase() === "unknown") {
      findings.push(finding("orange", "unknown-device",
        "Review: unknown device on your network — DeviceKnight can't tell what this is yet. It may be a guest's phone, or something you don't recognize.",
        "Check whether you recognize it; if not, change your Wi-Fi password and remove it."));
    }
    const text = [rec.vendor, rec.manufacturer, rec.model, rec.hostname, rec.friendly_name, type, rec.firmware, ...(rec.evidence || [])].join(" ");
    for (const rule of SEED_RULES) {
      if (rule.text && !rule.text.test(text)) continue;
      if (rule.type && !rule.type.test(type)) continue;
      if (rule.portsAny && !rule.portsAny.some((p) => ports.has(p))) continue;
      findings.push(finding(rule.severity, rule.id, rule.summary, rule.action));
    }
    const httpsOpen = [443, 8443, 5001].some((p) => ports.has(p));
    for (const port of [...ports].sort((a, b) => a - b)) {
      if (!RISKY_PORTS[port]) continue;
      if ((port === 80 || port === 8080) && httpsOpen) continue;
      const [severity, reason, action] = RISKY_PORTS[port];
      findings.push(finding(severity, `open-port-${port}`, reason, action));
    }
    const rate = rates[i];
    if (rate) {
      const [bpsIn, bpsOut] = rate, total = bpsIn + bpsOut;
      if (total >= 5_000_000) {
        findings.push(finding("orange", "high-traffic",
          `Unusual traffic, worth a look: this device moved data sustained at about ${mbps(total)} (${mbps(bpsIn)} in, ${mbps(bpsOut)} out). Heavy streaming or backups can explain this; so can a compromised device.`,
          "If you weren't streaming, backing up, or updating, check this device and consider unplugging it until you know why."));
      } else if (median && total >= 250_000 && total >= 8 * median) {
        findings.push(finding("orange", "traffic-outlier",
          `Unusual traffic, worth a look: this device moved about ${Math.round(total / median)}x more data than a typical device on your network (${mbps(total)} sustained).`,
          "Confirm you recognize the activity (streaming, backup, update); if not, investigate this device."));
      }
      if (bpsOut >= 250_000 && bpsOut >= 4 * Math.max(bpsIn, 1)) {
        findings.push(finding(bpsOut >= 1_000_000 ? "red" : "orange", "outbound-heavy",
          `Unusual traffic, worth a look: this device is sending out far more than it receives (${mbps(bpsOut)} out vs ${mbps(bpsIn)} in, sustained). Uploads and backups do this legitimately; so do botnets and data theft. This does not confirm malware.`,
          "If you weren't uploading or backing up, disconnect this device and have it checked."));
      }
    }
    const status = findings.reduce((worst, f) => (RANK[f.severity] > RANK[worst] ? f.severity : worst), "green");
    return { ...rec, status, findings };
  });
}
export function summarize(devices) {
  const counts = { green: 0, orange: 0, red: 0 };
  for (const d of devices || []) if (d.status in counts) counts[d.status]++;
  counts.total = counts.green + counts.orange + counts.red;
  return counts;
}

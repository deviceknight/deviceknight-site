// Owner device name/type overrides (Dec 31 dashboard request):
// "sorting by device type... ability to edit name or type of device,
// that way its easier to review findings."
//
// Overrides live on the home record keyed by deviceIdentity (MAC
// when the scan reports one, else IP+name), separate from the
// scanned inventory, so they survive rescans and are never written
// back into scanner data. Renaming/retyping your own list is free
// (it is the owner's own data); findings detail stays Knight.
//
// Honesty rules, enforced in api.mjs pub():
// - An owner type changes display/grouping and resolves the
//   "unknown device" finding (the owner just told us what it is).
// - It never clears a red finding, and it never changes a firmware
//   verdict: firmware-check always assesses the scanned device as
//   reported, not as relabeled. Relabeling a router "TV" cannot
//   hide its risks or claim a different maker's firmware train.
// - A swapped no-MAC device (same IP+name, different maker/model)
//   does not inherit the override, same guard as confirmations.
import { deviceIdentity } from "./changes.mjs";

export const OVERRIDE_CAP = 500;
export const OWNER_NAME_MAX = 60;

// Canonical types: the identify.mjs vocabulary plus Laptop (owners
// think "laptops" separately from desktops) and Other. Anything
// outside this list is rejected, never stored free-form.
export const DEVICE_TYPES = [
  "Phone / tablet / wearable",
  "Laptop",
  "Computer",
  "Camera / doorbell",
  "TV / streaming",
  "Printer",
  "Router / network gear",
  "Mesh Wi-Fi node",
  "Smart home / IoT",
  "NAS / storage",
  "Gaming / console",
  "Desk phone",
  "Other",
  "Unknown",
];

// Dashboard groups, in display order. Every canonical type maps to
// exactly one group; unrecognized scanned types fall back by keyword
// and finally to Unknown (never silently dropped from the list).
export const DEVICE_CATEGORIES = [
  { id: "network", label: "Routers & Wi-Fi" },
  { id: "phones", label: "Phones & tablets" },
  { id: "computers", label: "Computers & laptops" },
  { id: "cameras", label: "Cameras & doorbells" },
  { id: "tvs", label: "TVs & streaming" },
  { id: "printers", label: "Printers" },
  { id: "smart-home", label: "Smart home" },
  { id: "storage", label: "Storage" },
  { id: "gaming", label: "Gaming" },
  { id: "other", label: "Other" },
  { id: "unknown", label: "Unknown — needs identifying" },
];
const TYPE_CATEGORY = {
  "Phone / tablet / wearable": "phones",
  "Desk phone": "phones",
  "Laptop": "computers",
  "Computer": "computers",
  "Camera / doorbell": "cameras",
  "TV / streaming": "tvs",
  "Printer": "printers",
  "Router / network gear": "network",
  "Mesh Wi-Fi node": "network",
  "Smart home / IoT": "smart-home",
  "NAS / storage": "storage",
  "Gaming / console": "gaming",
  "Other": "other",
  "Unknown": "unknown",
};
const CATEGORY_LABEL = Object.fromEntries(
  DEVICE_CATEGORIES.map((c) => [c.id, c.label]));

// Aliases owners (and older scanner builds) actually send.
const TYPE_ALIASES = {
  phone: "Phone / tablet / wearable", tablet: "Phone / tablet / wearable",
  wearable: "Phone / tablet / wearable", iphone: "Phone / tablet / wearable",
  android: "Phone / tablet / wearable", "desk phone": "Desk phone",
  laptop: "Laptop", notebook: "Laptop", macbook: "Laptop",
  computer: "Computer", desktop: "Computer", pc: "Computer",
  windows: "Computer", mac: "Computer",
  camera: "Camera / doorbell", doorbell: "Camera / doorbell",
  tv: "TV / streaming", television: "TV / streaming",
  streaming: "TV / streaming", roku: "TV / streaming",
  printer: "Printer",
  router: "Router / network gear", gateway: "Router / network gear",
  network: "Router / network gear", "network gear": "Router / network gear",
  mesh: "Mesh Wi-Fi node", "mesh wi-fi": "Mesh Wi-Fi node",
  "wi-fi node": "Mesh Wi-Fi node", "wifi node": "Mesh Wi-Fi node",
  "smart home": "Smart home / IoT", iot: "Smart home / IoT",
  thermostat: "Smart home / IoT", speaker: "Smart home / IoT",
  nas: "NAS / storage", storage: "NAS / storage",
  gaming: "Gaming / console", console: "Gaming / console",
  other: "Other", unknown: "Unknown",
};

// Canonical type or null. Case/space-insensitive; never guesses
// beyond the alias table above.
export function normalizeDeviceType(v) {
  if (typeof v !== "string") return null;
  const s = v.trim().replace(/\s+/g, " ");
  if (!s) return null;
  const exact = DEVICE_TYPES.find((t) => t.toLowerCase() === s.toLowerCase());
  if (exact) return exact;
  return TYPE_ALIASES[s.toLowerCase()] || null;
}

// Group id for a type string (canonical, alias, or scanner free
// text). Keyword fallback keeps odd scanner types grouped sensibly;
// truly unrecognized is Unknown, shown — never hidden.
export function categoryOfType(type) {
  const canonical = normalizeDeviceType(type);
  if (canonical) return TYPE_CATEGORY[canonical];
  const s = String(type || "").toLowerCase();
  if (!s || s === "unknown") return "unknown";
  if (/router|gateway|mesh|wi-?fi|network|access point|switch/.test(s)) return "network";
  if (/camera|doorbell|dvr|nvr/.test(s)) return "cameras";
  if (/printer/.test(s)) return "printers";
  if (/tv|stream|roku|chromecast|fire/.test(s)) return "tvs";
  if (/phone|tablet|wearable|watch/.test(s)) return "phones";
  if (/computer|laptop|desktop|windows|mac|linux/.test(s)) return "computers";
  if (/nas|storage|disk/.test(s)) return "storage";
  if (/gaming|console|playstation|xbox|nintendo/.test(s)) return "gaming";
  if (/smart|iot|thermostat|speaker|light|plug|lock/.test(s)) return "smart-home";
  return "unknown";
}
export const categoryLabel = (id) => CATEGORY_LABEL[id] || "Unknown — needs identifying";

// Owner name: bounded plain text. Control characters are rejected
// (not silently stripped — the owner should see the error), markup
// is inert because the dashboard renders textContent only.
export function cleanOwnerName(v) {
  if (typeof v !== "string") return null;
  if (/[\u0000-\u001f\u007f-\u009f]/.test(v)) return null;
  const s = v.trim().replace(/\s+/g, " ");
  if (!s || s.length > OWNER_NAME_MAX) return null;
  return s;
}

const normFact = (v) => String(v || "").trim().toLowerCase();

// One stored override, cleaned for use/export. Corrupt entries fail
// closed (ignored), never throw and never grant a relabel.
export function cleanOverride(v) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const name = v.name === undefined ? undefined : cleanOwnerName(v.name);
  const type = v.type === undefined ? undefined : normalizeDeviceType(v.type);
  if (name === null || type === null) return null;
  if (!name && !type) return null;
  return {
    ...(name ? { name } : {}),
    ...(type ? { type } : {}),
    at: typeof v.at === "string" && Number.isFinite(Date.parse(v.at)) ? v.at : null,
    source: "owner",
    ...(typeof v.manufacturer === "string" && v.manufacturer
      ? { manufacturer: v.manufacturer.slice(0, 80) } : {}),
    ...(typeof v.model === "string" && v.model
      ? { model: v.model.slice(0, 120) } : {}),
  };
}

export function cleanOverrides(map) {
  const out = {};
  if (!map || typeof map !== "object" || Array.isArray(map)) return out;
  for (const [k, v] of Object.entries(map)) {
    if (typeof k !== "string" || !k || k.length > 320) continue;
    const cleaned = cleanOverride(v);
    if (cleaned) out[k] = cleaned;
  }
  return pruneOverrides(out);
}

export function pruneOverrides(map) {
  const entries = Object.entries(map || {})
    .sort((a, b) => Date.parse(a[1]?.at || 0) - Date.parse(b[1]?.at || 0));
  return Object.fromEntries(entries.slice(-OVERRIDE_CAP));
}

// Apply overrides to analyzed devices for display. Original scanned
// name/type are preserved as detected_name/detected_type; findings
// and status are NOT touched here (api.mjs merges finding honesty).
export function applyDeviceOverrides(devices, overrides) {
  const map = cleanOverrides(overrides);
  return (devices || []).map((d) => {
    const detectedType = String(d?.device_type || d?.type || "").trim();
    const base = {
      ...d,
      detected_type: detectedType || undefined,
      device_category: categoryOfType(detectedType),
    };
    const ov = map[deviceIdentity(d)];
    if (!ov) return base;
    // Swapped-device guard: same identity, different reported
    // maker/model than when the owner labeled it — do not inherit.
    for (const key of ["manufacturer", "model"]) {
      if (ov[key] && d?.[key] && normFact(ov[key]) !== normFact(d[key])) {
        return { ...base, owner_override_stale: true };
      }
    }
    return {
      ...base,
      ...(ov.name ? { owner_name: ov.name } : {}),
      ...(ov.type ? { owner_type: ov.type, device_type: ov.type,
        device_category: categoryOfType(ov.type) } : {}),
      owner_edited: true,
      owner_edited_at: ov.at || undefined,
    };
  });
}

// Device identity inference (Dec 30 live-test fix): manufacturer/type
// from MAC OUI + hostname/friendly patterns when the device itself
// reports nothing (Ring/Vilo are cloud-managed and answer nothing
// locally — but we still know who they are). Inference only fills
// blanks; reported values always win. No model is ever invented.
// OUI prefixes curated/verified Dec 30, 2026 (IEEE registry mirrors;
// Vilo E8DA00 = Kivo Technology per FCC label; Yealink 805EC0).
const OUI = {
  // Ring LLC blocks (IEEE) — note many Ring units use chip-vendor
  // MACs, so hostname pattern below matters as much as OUI.
  "00B463": ["Ring", "Camera / doorbell"], "187F88": ["Ring", "Camera / doorbell"],
  "242BD6": ["Ring", "Camera / doorbell"], "343EA4": ["Ring", "Camera / doorbell"],
  "50E467": ["Ring", "Camera / doorbell"], "54E019": ["Ring", "Camera / doorbell"],
  "5C475E": ["Ring", "Camera / doorbell"], "649A63": ["Ring", "Camera / doorbell"],
  "90486C": ["Ring", "Camera / doorbell"], "9C7613": ["Ring", "Camera / doorbell"],
  "AC9FC3": ["Ring", "Camera / doorbell"], "C4DBAD": ["Ring", "Camera / doorbell"],
  "CC3BFB": ["Ring", "Camera / doorbell"], "001B5E": ["Ring", "Camera / doorbell"],
  "8C85C1": ["Ring", "Camera / doorbell"],
  "E8DA00": ["Vilo", "Mesh Wi-Fi node"],
  "805EC0": ["Yealink", "Desk phone"], "805E0C": ["Yealink", "Desk phone"],
  "001243": ["Roku", "TV / streaming"], "B0A737": ["Roku", "TV / streaming"],
  "C8319F": ["Roku", "TV / streaming"], "D83134": ["Roku", "TV / streaming"],
  "001E58": ["Ubiquiti", "Router / network gear"], "24A43C": ["Ubiquiti", "Router / network gear"],
  "44D9E7": ["Ubiquiti", "Router / network gear"], "788A20": ["Ubiquiti", "Router / network gear"],
  "B4FBE4": ["Ubiquiti", "Router / network gear"], "F09FC2": ["Ubiquiti", "Router / network gear"],
  "001A2B": ["Synology", "NAS / storage"], "9009D0": ["Synology", "NAS / storage"],
  "00089B": ["QNAP", "NAS / storage"],
  "001788": ["Philips Hue", "Smart home / IoT"], "ECB5FA": ["Philips Hue", "Smart home / IoT"],
  "001A4D": ["Sonos", "Smart home / IoT"], "347E5C": ["Sonos", "Smart home / IoT"],
  "B8E937": ["Sonos", "Smart home / IoT"],
  "001F7B": ["Wyze", "Camera / doorbell"], "2CAA8E": ["Wyze", "Camera / doorbell"],
  "7C78B2": ["Wyze", "Camera / doorbell"],
  "000E8F": ["Axis", "Camera / doorbell"], "ACCC8E": ["Axis", "Camera / doorbell"],
  "000E2D": ["Hikvision", "Camera / doorbell"], "C056E3": ["Hikvision", "Camera / doorbell"],
  "001F54": ["Dahua", "Camera / doorbell"], "3CEF8C": ["Dahua", "Camera / doorbell"],
};
// Hostname / friendly-name / vendor patterns, first match wins.
const PATTERNS = [
  // Ring as a standalone token (front-ring-doorbell, Ring-6028), never
  // a substring: "String Lights" must not match.
  [/(?:^|[-_ ])ring(?:[-_ ]|$)|ring[-_ ](?:doorbell|camera)/i, "Ring", "Camera / doorbell"],
  [/\bvilo(?![a-z])/i, "Vilo", "Mesh Wi-Fi node"],
  [/amplifi|afi-[a-z]/i, "AmpliFi (Ubiquiti)", "Router / network gear"],
  [/yealink|sip-t\d/i, "Yealink", "Desk phone"],
  [/dsldevice|at&t[-_ ]gateway|arris[-_ ]bgw|pace[-_ ]5268|nvg\d|^attlocal(\.net)?$/i, "AT&T gateway", "Router / network gear"],
  // TV maker beats the streaming platform it runs: a TCL Roku TV is a
  // TCL TV, not a Roku box.
  [/\btcl\b/i, "TCL", "TV / streaming"],
  [/\broku(?![a-z])/i, "Roku", "TV / streaming"],
  // Router/mesh makers whose name alone settles the type. ASUS needs a
  // router cue (ASUS also makes laptops); Netgear Orbi is mesh first.
  [/\brog[- ]?ax\d|\brt-(?:ax|ac|be)\d|\basus(?:tek)?\b[^]*\b(?:router|rog)\b/i, "ASUS", "Router / network gear"],
  [/\borbi\b/i, "Netgear", "Mesh Wi-Fi node"],
  [/\bnetgear\b/i, "Netgear", "Router / network gear"],
  [/\beero\b/i, "eero", "Mesh Wi-Fi node"],
  [/\bmeta[-_ ]quest\b|\bquest[-_ ]?[23]\b|\boculus\b/i, "Meta", "Gaming / console"],
  // Smart-home brands before the generic thermostat rule below, so an
  // ecobee thermostat is never claimed by Google/Nest.
  [/\becobee\b/i, "ecobee", "Smart home / IoT"],
  [/\blutron\b|\bcaseta\b/i, "Lutron", "Smart home / IoT"],
  [/\bkasa\b/i, "TP-Link", "Smart home / IoT"],
  // android-<id> hostnames are phones/tablets; maker stays unknown
  // (null) unless the vendor string names one.
  [/android[-_ ]?tv/i, null, "TV / streaming"],
  [/\bandroid(?![-_ ]?tv\b)(?:[-_ ]|$)/i, null, "Phone / tablet / wearable"],
  [/samsung.*(?:fridge|refrigerator|washer|dryer|oven|dishwasher)/i, "Samsung", "Smart home / IoT"],
  [/tizen|samsung.*tv|tv.*samsung/i, "Samsung", "TV / streaming"],
  // ENVY needs a model number: HP also sells ENVY laptops, and the
  // bare word is not a printer. Canon is a token, never a substring
  // ("canonical-server" is not a Canon printer).
  [/laserjet|officejet|deskjet|\benvy[-_ ]?\d|\bhp[0-9a-f]{6}\b/i, "HP", "Printer"],
  [/ecotank|\bepson\b/i, "Epson", "Printer"],
  [/\bpixma\b|\bcanon\b/i, "Canon", "Printer"],
  [/brother[-_ ](mfc|hl|dcp)/i, "Brother", "Printer"],
  [/chromecast/i, "Google", "TV / streaming"],
  [/nest[-_ ](cam|camera|doorbell)/i, "Google", "Camera / doorbell"],
  [/google[-_ ]home|\bnest\b/i, "Google", "Smart home / IoT"],
  // A thermostat alone names no maker (ecobee/Honeywell/Nest all make
  // them); type only, vendor fallback below can still name the maker.
  [/thermostat/i, null, "Smart home / IoT"],
  [/fire[-_ ]?tv/i, "Amazon", "TV / streaming"],
  // Echo needs a model word: a computer named "echo-workstation" is
  // not an Amazon speaker. Alexa alone still settles it.
  [/\becho[-_ ]?(?:dot|show|studio|pop|flex|auto|hub)\b|\balexa\b/i, "Amazon", "Smart home / IoT"],
  [/apple[-_ ]?tv/i, "Apple", "TV / streaming"],
  [/apple[-_ ]?watch/i, "Apple", "Phone / tablet / wearable"],
  [/galaxy/i, "Samsung", "Phone / tablet / wearable"],
  [/\bpixel(?![-_ ]?(?:lights?|strip)\b)/i, "Google", "Phone / tablet / wearable"],
  [/playstation|\bps5\b|\bps4\b/i, "Sony", "Gaming / console"],
  [/xbox/i, "Microsoft", "Gaming / console"],
  [/nintendo/i, "Nintendo", "Gaming / console"],
  [/lg[ -]?(washer|dryer|fridge|refrigerator|dishwasher|oven)/i, "LG", "Smart home / IoT"],
  [/\bsonos\b/i, "Sonos", "Smart home / IoT"],
  [/hue[-_ ]bridge|philips[-_ ]hue/i, "Philips Hue", "Smart home / IoT"],
  [/diskstation|synology/i, "Synology", "NAS / storage"],
  [/qnap/i, "QNAP", "NAS / storage"],
  [/iphone|ipad/i, "Apple", "Phone / tablet / wearable"],
  [/macbook|imac|mac[-_ ]?mini/i, "Apple", "Computer"],
  [/bravia/i, "Sony", "TV / streaming"],
  [/webos|lg[-_ ]?tv/i, "LG", "TV / streaming"],
  [/wyze/i, "Wyze", "Camera / doorbell"],
  [/hikvision/i, "Hikvision", "Camera / doorbell"],
  [/dahua/i, "Dahua", "Camera / doorbell"],
  [/reolink/i, "Reolink", "Camera / doorbell"],
  [/doorbell/i, null, "Camera / doorbell"],
  [/printer/i, null, "Printer"],
  [/gateway|router/i, null, "Router / network gear"],
];
const ouiOf = (mac) => String(mac || "").replace(/[^0-9a-f]/gi, "").toUpperCase().slice(0, 6);
// Vendor string from the scanner OUI map counts as manufacturer,
// normalized to the brand people recognize (ASUSTek -> ASUS).
function vendorMaker(rec) {
  if (!rec.vendor || /private|randomized/i.test(rec.vendor)) return undefined;
  const v = String(rec.vendor).replace(/\/Amazon$/, "").trim();
  if (/^asustek$/i.test(v)) return "ASUS";
  return v || undefined;
}
// Returns {manufacturer?, type?} inferred, or {} when truly unknown.
export function inferIdentity(rec) {
  const text = [rec.hostname, rec.friendly_name, rec.name, rec.vendor,
    rec.manufacturer, rec.model].filter(Boolean).join(" ")
    .replace(/\.attlocal\.net\b/gi, ""); // DNS suffix on EVERY device, not a maker
  for (const [re, maker, type] of PATTERNS) {
    if (re.test(text)) {
      // A type-only pattern (generic gateway/router/printer/thermostat,
      // android- hostname) must not block the vendor/OUI maker: an
      // "XB8 Gateway" from Technicolor is a Technicolor router.
      return { manufacturer: maker || OUI[ouiOf(rec.mac)]?.[0] || vendorMaker(rec), type };
    }
  }
  const hit = OUI[ouiOf(rec.mac)];
  if (hit) return { manufacturer: hit[0], type: hit[1] };
  const vendor = vendorMaker(rec);
  if (vendor) return { manufacturer: vendor };
  return {};
}
// Fill blanks in-place on a copy; reported values win. A device we can
// name is never "unknown".
export function enrichIdentity(rec) {
  const out = { ...rec };
  // Stored-inventory repair: older scans stamped manufacturer
  // "AT&T gateway" on every device (attlocal DNS suffix). Clear it on
  // anything that is not itself the gateway so inference can name the
  // real maker; the gateway keeps it.
  const host = String(out.hostname || out.friendly_name || out.name || "");
  const isGateway = /dsldevice|arris bgw|pace 5268|nvg\d/i.test(host) ||
    /^attlocal(\.net)?$/i.test(host.trim()) ||
    (/router|gateway/i.test(String(out.device_type || out.type || "")) && /attlocal/i.test(host));
  if (/^at&t gateway$/i.test(String(out.manufacturer || "")) && !isGateway) delete out.manufacturer;
  if (/^at&t gateway$/i.test(String(out.vendor || "")) && !isGateway) delete out.vendor;
  const inf = inferIdentity(out);
  if (!out.manufacturer && inf.manufacturer) out.manufacturer = inf.manufacturer;
  const type = String(out.device_type || out.type || "").trim();
  if ((!type || type.toLowerCase() === "unknown") && inf.type) out.device_type = inf.type;
  return out;
}

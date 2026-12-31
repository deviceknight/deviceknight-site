// Curated firmware knowledge, checked against official maker pages on
// 2026-12-30. Rules:
// - latestKnown is set ONLY where the maker publishes an exact latest
//   version for an identifiable model/family. Never invent a version.
// - Everything else is "maker check needed": exact model decides, and
//   the maker's own app/menu is the authority. We link the official
//   support/update page and give the plain menu path.
// - A verdict of up-to-date/update-available requires BOTH a reported
//   firmware version from the scan AND a curated latestKnown.
// - Manufacturer/vendor/model evidence must agree with the catalog
//   maker; a name/hostname alone cannot claim a verdict when the scan
//   names a different maker. Prerelease firmware (beta/rc/…) is never
//   the catalogued release, and a leading build number never masks
//   the real version.
// - Nothing here updates a device. After any maker update, only a new
//   scan confirms the new version.

export const FIRMWARE_CHECKED_DATE = "2026-12-30";

// Each entry: match(deviceText, reportedFirmware) -> bool,
// latestKnown (string|null), maker, supportUrl (official domain only),
// howTo (plain menu path), note.
export const FIRMWARE_CATALOG = [
  {
    id: "vilo-wifi6",
    maker: "Vilo",
    family: "Vilo Wi-Fi 6 mesh",
    // Family identified by reported firmware train 5.17.x (official
    // release notes split Wi-Fi 5 = 5.16.x, Wi-Fi 6 = 5.17.x).
    match: (text, fw) => /vilo/i.test(text) && /^5\.17\./.test(fw || ""),
    latestKnown: "5.17.0.109",
    supportUrl: "https://support.viloliving.com/hc/en-us/articles/4406640501143-App-Firmware-Release-Notes",
    howTo: "Open the Vilo app → Settings → Firmware Upgrade. If an update is offered, tap Upgrade All.",
    note: "Latest version in Vilo's official release notes, checked 2026-12-30.",
  },
  {
    id: "vilo-wifi5",
    maker: "Vilo",
    family: "Vilo Wi-Fi 5 mesh",
    match: (text, fw) => /vilo/i.test(text) && /^5\.16\./.test(fw || ""),
    latestKnown: "5.16.1.33",
    supportUrl: "https://support.viloliving.com/hc/en-us/articles/4406640501143-App-Firmware-Release-Notes",
    howTo: "Open the Vilo app → Settings → Firmware Upgrade. If an update is offered, tap Upgrade All.",
    note: "Latest version in Vilo's official release notes, checked 2026-12-30.",
  },
  {
    id: "vilo-generic",
    maker: "Vilo",
    family: "Vilo mesh",
    match: (text) => /vilo/i.test(text),
    latestKnown: null,
    supportUrl: "https://support.viloliving.com/hc/en-us/articles/4408795913751-How-to-Update-Your-Vilo-Firmware",
    howTo: "Open the Vilo app → Settings → Firmware Upgrade. The app says “Latest version” when you are current, and offers Upgrade All when you are not. You can also turn on Automatic Firmware Upgrade there.",
    note: "Maker check needed — Vilo Wi-Fi 5 and Wi-Fi 6 use different firmware, and this scan did not report which one this is or its version.",
  },
  {
    id: "amplifi-alien",
    maker: "AmpliFi", makerRe: /amplifi|ubiquiti|afi-/i,
    family: "AmpliFi Alien",
    // "Alien" must come from maker/model evidence, or from the name
    // only when maker/model name no other AmpliFi model: an AFI-HD
    // renamed "AmpliFi Alien" is an HD, not an Alien (AFI-ALN is the
    // Alien's own model code and counts as Alien evidence).
    match: (text, fw, strong = "") => /amplifi|ubiquiti/i.test(text) &&
      (/alien|afi-aln/i.test(strong) ||
        (!/\bafi-[a-z]|\bhd\b|instant|gamer/i.test(strong) && /alien/i.test(text))),
    latestKnown: "4.0.6",
    supportUrl: "https://help.amplifi.com/hc/en-us/articles/231456348-Firmware-Release-Notes",
    howTo: "Open the AmpliFi app → tap the router → Update. The app checks and offers the update if one is available. Wi-Fi drops briefly while it restarts.",
    note: "Latest Alien version in AmpliFi's official release notes, checked 2026-12-30.",
  },
  {
    id: "amplifi-generic",
    maker: "AmpliFi", makerRe: /amplifi|ubiquiti|afi-/i,
    family: "AmpliFi router",
    match: (text) => /amplifi|afi-/i.test(text),
    latestKnown: null,
    supportUrl: "https://help.amplifi.com/hc/en-us/articles/360017450154-Updating-or-Rolling-Back-the-AmpliFi-Firmware",
    howTo: "Open the AmpliFi app → tap the router → About shows the current version; Update checks for a newer one and offers it if available. Wi-Fi drops briefly while it restarts.",
    note: "Maker check needed — AmpliFi HD, Instant, Gamer's Edition and Alien use different firmware, and the exact model decides.",
  },
  {
    id: "yealink-t53w",
    maker: "Yealink", makerRe: /yealink|sip-t/i,
    family: "Yealink SIP-T53W desk phone",
    match: (text) => /yealink/i.test(text) || /sip-t53w/i.test(text),
    latestKnown: null,
    supportUrl: "https://support.yealink.com/docs/sip-t53w/introduction/d8a7851e963d4b4eb7fcbb234bd0d379",
    howTo: "Desk phones are usually updated by the phone service provider, not by hand. If this phone came from your provider, ask them to push the current firmware — updating it yourself can break its settings.",
    note: "Maker check needed — Yealink publishes firmware per exact model on its support site, and provider-managed phones should stay on the provider's version.",
  },
  {
    id: "roku",
    maker: "Roku", makerRe: /roku|tcl|hisense/i,
    family: "Roku streaming device",
    match: (text) => /roku/i.test(text),
    latestKnown: null,
    supportUrl: "https://support.roku.com/en-ca/article/update-the-software-on-your-streaming-device",
    howTo: "On the Roku remote: Home → Settings → System → Software update → Check Now. Roku also checks by itself every day or so.",
    note: "Maker check needed — Roku rolls software out by model, so the Roku itself is the authority.",
  },
  {
    id: "samsung-tv",
    maker: "Samsung", makerRe: /samsung|tizen/i,
    family: "Samsung TV",
    match: (text) => /samsung|tizen/i.test(text),
    latestKnown: null,
    supportUrl: "https://www.samsung.com/uk/support/tv-audio-video/how-do-i-update-the-software-on-my-samsung-smart-tv/",
    howTo: "On the TV remote: Settings → Support → Software Update → Update Now (newer models: Settings → All Settings → Support). Turn on Auto Update in the same menu.",
    note: "Maker check needed — Samsung firmware is per exact TV model and year, so the TV's own menu is the authority.",
  },
  {
    id: "hp-printer",
    maker: "HP", makerRe: /\bhp\b|hewlett|laserjet|officejet|deskjet/i,
    family: "HP printer",
    match: (text) => /\bhp\b|hewlett/i.test(text),
    latestKnown: null,
    supportUrl: "https://support.hp.com/us-en/document/ish_1776648-1643972-16",
    howTo: "Open the HP app → your printer → Advanced Settings → General → Firmware Update. Or use the printer's own control panel update option. Never turn the printer off during an update.",
    note: "Maker check needed — HP firmware is per exact printer model, so the HP app or printer panel is the authority.",
  },
  {
    id: "ring",
    maker: "Ring", makerRe: /\bring\b|amazon/i,
    family: "Ring device",
    match: (text) => /\bring\b/i.test(text),
    latestKnown: null,
    supportUrl: "https://ring.com/support/articles/d89ce/Firmware-updates-for-Ring-devices?redirect=true",
    howTo: "Ring updates itself automatically — there is no update button to press. Keep it powered and on Wi-Fi; the Ring app's Device Health page shows its status.",
    note: "Maker check needed — Ring pushes firmware automatically by model; nothing for you to install by hand.",
  },
  {
    id: "att-gateway",
    maker: "AT&T", makerRe: /at&t|arris|pace|nokia|bgw\d|dsldevice/i,
    family: "AT&T gateway",
    match: (text) => /at&t|bgw\d+|dsldevice|pace 5268|nvg\d/i.test(text),
    latestKnown: null,
    supportUrl: "https://www.att.com/support/article/fixed-wireless-internet/KM1175558/",
    howTo: "AT&T manages gateway software. Restarting the gateway (Smart Home Manager app → Wi-Fi → your gateway → Restart) picks up the latest version. It takes 10–15 minutes to come back.",
    note: "Maker check needed — the gateway is AT&T-managed; exact model decides and AT&T pushes the software.",
  },
];

// Parse the real dotted version out of a reported firmware string.
// - A prerelease (beta/rc/alpha/preview/dev/nightly, or a letter
//   suffix on the version) is NOT the release: returns null so the
//   verdict degrades to cant-tell, never up-to-date.
// - "build 9999 version 4.0.5" parses 4.0.5: a version keyword wins
//   over a leading build number, which must not mask the real version.
// - A bare number with no dots ("9999", "406") is not a version here.
export function parseVersion(v) {
  const s = String(v ?? "").trim();
  if (!s) return null;
  if (/\b(?:beta|alpha|rc\d*|preview|nightly|snapshot|dev|pre-?release)\b/i.test(s)) return null;
  const kw = s.match(/(?:version|ver\.?|firmware|fw|release)\s*[:#]?\s*v?(\d+(?:\.\d+)+)/i);
  const m = kw || s.match(/v?(\d+(?:\.\d+)+)/i);
  if (!m) return null;
  if (!kw) {
    // No version keyword anchors the number, so it must stand alone:
    // glued to a word/sign ("beta4.0.6", "-4.0.6") it is not a plain
    // release, and a second, different dotted number ("2026.12.30
    // (4.0.5)", "hardware 9.9 rev 4.0.5") makes which one is the
    // firmware ambiguous. Ambiguous degrades to cant-tell, never to
    // picking the larger/first number and claiming up-to-date.
    if (m.index > 0 && /[a-z0-9._-]/i.test(s[m.index - 1])) return null;
    const all = [...s.matchAll(/\d+(?:\.\d+)+/g)].map((x) => x[0]);
    if (new Set(all).size > 1) return null;
  }
  // Letter/dash/plus suffix glued to the version (4.0.6a, 4.0.6-beta,
  // 4.0.6+build999) is a different, unverified build — not the
  // catalogued release.
  const rest = s.slice(m.index + m[0].length);
  if (/^[-_]?[a-z]/i.test(rest) || /^\+[a-z0-9]/i.test(rest)) return null;
  return m[1];
}

// Numeric dotted version compare: "5.17.0.109" vs "5.17.0.99" -> 1.
// Returns -1/0/1, or null if either side has no parseable release
// version (see parseVersion). A lone integer ("4") still compares,
// for callers comparing plain version components.
export function compareVersions(a, b) {
  const parse = (v) => {
    const dotted = parseVersion(v);
    if (dotted) return dotted.split(".").map(Number);
    const m = String(v ?? "").trim().match(/^v?(\d+)$/i);
    return m ? [Number(m[1])] : null;
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  return 0;
}

export function deviceText(d) {
  return [d?.manufacturer, d?.vendor, d?.model, d?.name, d?.friendly_name,
    d?.hostname, d?.type, d?.device_type].filter(Boolean).join(" ");
}

// Assess one scanned device. Returns a plain, honest result object the
// dashboard can render verbatim.
export function assessFirmware(device) {
  const reported = String(device?.firmware || device?.firmwareVersion || "").trim() || null;
  const text = deviceText(device);
  if (/computer|windows|macbook|imac|mac[-_ ]?mini|linux/i.test(text) || device?.operatingSystem) {
    // Guidance must name the right OS: a MacBook told to open Windows
    // Update (or a Linux box likewise) is wrong help, not honest help.
    const osText = `${text} ${device?.operatingSystem || ""}`;
    const isMac = /macbook|imac|mac[-_ ]?mini|macos|os x/i.test(osText) && !/windows/i.test(osText);
    const isLinux = !isMac && /linux|ubuntu|debian|fedora/i.test(osText) && !/windows/i.test(osText);
    const osName = isMac ? "macOS" : isLinux ? "your system" : "Windows";
    return { reported, maker: device?.manufacturer || null, family: "Computer",
      latestKnown: null,
      supportUrl: isMac ? "https://support.apple.com/en-us/108382"
        : isLinux ? null
        : "https://support.microsoft.com/en-us/windows/get-the-latest-windows-update-7d8f2551-71df-4503-8c6f-0f28b0a6d2c5",
      howTo: isMac ? "Apple menu → System Settings → General → Software Update. Install what is offered, then restart if asked."
        : isLinux ? "Open your system's software updater and install what is offered, then restart if asked."
        : "Settings → Windows Update → Check for updates. Install what is offered, then restart if asked.",
      note: "Computers update through their operating system, not device firmware.",
      checkedDate: FIRMWARE_CHECKED_DATE, verdict: "cant-tell",
      headline: isMac ? "Check for macOS updates" : isLinux ? "Check for system updates" : "Check Windows Update",
      detail: (device?.operatingSystem ? `Operating system: ${device.operatingSystem}. ` : "") +
        `This computer updates through ${osName === "your system" ? "its operating system" : osName + " Update"}, not firmware.` +
        (isMac || isLinux ? " Confirm above once you have checked."
          : " The PC check tracks how recent its Windows updates are; confirm above once you have checked.") };
  }
  // Evidence gate: a name/hostname alone must not claim a maker's
  // firmware verdict when the scan's manufacturer/vendor/model say
  // otherwise (a Netgear renamed "AmpliFi Alien" is not an Alien).
  // Name-only records (no manufacturer/vendor/model at all) still
  // match, as before. The .attlocal.net DNS suffix rides on every
  // device behind an AT&T gateway, so it is stripped, not evidence.
  const strip = (s) => s.replace(/\.attlocal\.net\b/gi, "");
  const strong = strip([device?.manufacturer, device?.vendor, device?.model]
    .filter(Boolean).join(" "));
  const weak = strip([device?.name, device?.friendly_name, device?.hostname]
    .filter(Boolean).join(" "));
  const evidence = [strong, weak].filter(Boolean).join(" ");
  const parsed = reported ? parseVersion(reported) : null;
  const entry = FIRMWARE_CATALOG.find((e) => {
    if (strong) {
      const makerRe = e.makerRe || new RegExp(`\\b${e.maker}\\b`, "i");
      if (!makerRe.test(strong)) return false;
    }
    // Match on the parsed release version so a build-number prefix
    // cannot pick the wrong family/train; prereleases parse to null
    // and fall through to the generic maker-check entry.
    return e.match(evidence, parsed || "", strong);
  }) || null;

  const base = {
    reported,
    maker: entry?.maker || null,
    family: entry?.family || null,
    latestKnown: entry?.latestKnown || null,
    supportUrl: entry?.supportUrl || null,
    howTo: entry?.howTo || null,
    note: entry?.note || null,
    checkedDate: FIRMWARE_CHECKED_DATE,
  };

  if (entry?.latestKnown && reported) {
    const cmp = compareVersions(reported, entry.latestKnown);
    if (cmp !== null && cmp >= 0) {
      return { ...base, verdict: "up-to-date",
        headline: "Up to date",
        detail: `Firmware reported: ${reported}. Latest known for ${entry.family}: ${entry.latestKnown} (${entry.maker}, checked ${FIRMWARE_CHECKED_DATE}).` };
    }
    if (cmp !== null && cmp < 0) {
      return { ...base, verdict: "update-available",
        headline: "Update available",
        detail: `Firmware reported: ${reported}. Latest known for ${entry.family}: ${entry.latestKnown} (${entry.maker}, checked ${FIRMWARE_CHECKED_DATE}).` };
    }
  }

  // Honest unknown: no curated latest, or device didn't report firmware.
  return { ...base, verdict: "cant-tell",
    headline: "Can't tell yet",
    detail: reported
      ? `Firmware reported: ${reported}. ${entry ? entry.note : "Maker check needed — exact model decides, and we don't have a verified latest version for this device yet."}`
      : `This device didn't report its firmware in the scan. ${entry ? entry.note : "Maker check needed — exact model decides."}` };
}

import { NextResponse } from "next/server";
import dns from "dns/promises";

export const runtime = "nodejs";

interface Finding {
  label: string;
  severity: "safe" | "warning" | "danger";
  detail: string;
}

const TRUSTED_BRANDS: Record<string, string[]> = {
  easypaisa: ["easypaisa.com.pk"],
  jazzcash: ["jazzcash.com.pk"],
  meezan: ["meezanbank.com"],
  hbl: ["hbl.com"],
  ubl: ["ubldigital.com"],
  nadra: ["nadra.gov.pk"],
  fbr: ["fbr.gov.pk", "iris.fbr.gov.pk"],
  secp: ["secp.gov.pk"],
  bisp: ["bisp.gov.pk"],
  nccia: ["nccia.gov.pk"],
  whatsapp: ["whatsapp.com", "wa.me"],
  instagram: ["instagram.com"],
  facebook: ["facebook.com", "fb.com"],
  paypal: ["paypal.com"],
  binance: ["binance.com"],
  google: ["google.com"],
};

const RISKY_TLDS = new Set(["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "loan", "work", "vip", "cfd", "sbs", "icu", "shop"]);
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "shorturl.at", "is.gd", "ow.ly", "rebrand.ly"]);

const SCAM_PATTERNS: { regex: RegExp; weight: number; title: string; detail: string }[] = [
  { regex: /\b(otp|6[- ]?digit|verification code|pin code|mpin|code send|code bhej)\b/i, weight: 38, title: "OTP / Verification Code Theft", detail: "Asks for a one-time passcode or MPIN. Banks and official platforms never ask for OTPs." },
  { regex: /(bisp|benazir|ehsaas|8171|25,?000|35,?000|inaam|inam|lucky draw|jeeto pakistan|prize won)/i, weight: 35, title: "Fake Prize / BISP Welfare Lure", detail: "Matches common Pakistani fake BISP/Ehsaas/prize-draw SMS fraud patterns." },
  { regex: /(easypaisa|jazzcash|bank account).*(block|suspend|verify|update|expire|kyc)/i, weight: 34, title: "Fake Bank / Wallet Suspension Threat", detail: "Threatens wallet or bank account closure to panic you into clicking a phishing link." },
  { regex: /(guaranteed profit|daily income|paid task|like and earn|youtube task|crypto signal|double your money|invest.*profit)/i, weight: 32, title: "Easy-Money / Task Scam Pattern", detail: "Promises guaranteed daily returns or paid social-media tasks that later demand deposits." },
  { regex: /(paid collab|brand deal|copyright violation|account will be deleted|blue tick|verify your page)/i, weight: 28, title: "Social Media Account Takeover Bait", detail: "Common Instagram/Facebook DM tactic used to steal creator logins." },
  { regex: /(pay now|within 24 hours|account blocked|leaked|viral video|private photos)/i, weight: 32, title: "Urgency / Extortion Pressure", detail: "Uses artificial countdowns or blackmail pressure to stop you from verifying." },
];

function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s<>"']+|(?:www\.)?[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:\/[^\s<>"']*)?/g) || [];
  const clean: string[] = [];
  for (const raw of matches) {
    const trimmed = raw.replace(/[.,);!?]+$/, "");
    if (!trimmed.includes(".") || trimmed.includes("@")) continue;
    const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
      const u = new URL(normalized);
      if (u.hostname.includes(".")) clean.push(u.href);
    } catch {}
  }
  return Array.from(new Set(clean)).slice(0, 3);
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, ms = 4500) {
  const ctrl = new AbortController();
  const id = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(id);
  }
}

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const input = String(body?.input || "").trim();
    if (!input || input.length < 3) {
      return NextResponse.json({ error: "Please paste a URL, phone message, or suspicious DM to analyze." }, { status: 400 });
    }

    let riskScore = 0;
    const findings: Finding[] = [];
    const urls = extractUrls(input);

    // 1. Analyze Message Text Heuristics (Urdu / Roman Urdu / English)
    for (const pat of SCAM_PATTERNS) {
      if (pat.regex.test(input)) {
        riskScore += pat.weight;
        findings.push({ label: pat.title, severity: "danger", detail: pat.detail });
      }
    }

    // 2. Real Technical Analysis for Detected URL(s)
    let inspectedUrl: string | null = null;
    let finalUrl: string | null = null;
    let domainAgeDays: number | null = null;
    let dnsResolved: boolean | null = null;
    let ipAddresses: string[] = [];

    if (urls.length > 0) {
      inspectedUrl = urls[0];
      let targetUrlObj = new URL(inspectedUrl);

      // Plain HTTP check
      if (inspectedUrl.startsWith("http://")) {
        riskScore += 18;
        findings.push({ label: "Unencrypted HTTP Link", severity: "warning", detail: "Link does not use HTTPS encryption." });
      }

      // Shortener check & Live Server-Side Redirect Unshortening
      if (SHORTENERS.has(targetUrlObj.hostname.toLowerCase())) {
        riskScore += 15;
        findings.push({ label: "URL Shortener Detected", severity: "warning", detail: `${targetUrlObj.hostname} hides the true destination URL. Attempting live expansion...` });
      }

      try {
        const res = await fetchWithTimeout(inspectedUrl, { method: "HEAD", redirect: "follow" }, 4500);
        finalUrl = res.url || inspectedUrl;
        targetUrlObj = new URL(finalUrl);
        if (finalUrl !== inspectedUrl) {
          findings.push({ label: "Redirect Destination Uncovered", severity: "warning", detail: `Redirects live to: ${finalUrl}` });
        }
      } catch {
        finalUrl = inspectedUrl;
      }

      const host = targetUrlObj.hostname.toLowerCase().replace(/^www\./, "");
      const tld = host.split(".").pop() || "";

      // Real IP-literal URL check
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        riskScore += 40;
        findings.push({ label: "Raw IP Address URL", severity: "danger", detail: `Uses raw IP (${host}) instead of a registered domain — high phishing indicator.` });
      }

      // Punycode / Homograph attack check
      if (host.includes("xn--")) {
        riskScore += 35;
        findings.push({ label: "Punycode / Lookalike Characters", severity: "danger", detail: "Domain uses internationalized Punycode characters often abused to spoof trusted brands." });
      }

      // Risky TLD check
      if (RISKY_TLDS.has(tld)) {
        riskScore += 22;
        findings.push({ label: `High-Risk Top-Level Domain (.${tld})`, severity: "warning", detail: `Free/low-cost .${tld} domains are heavily used in disposable phishing campaigns.` });
      }

      // Brand Impersonation / Lookalike Check
      for (const [brand, officialDomains] of Object.entries(TRUSTED_BRANDS)) {
        const isOfficial = officialDomains.some((d) => host === d || host.endsWith(`.${d}`));
        if (isOfficial) {
          findings.push({ label: "Verified Official Domain", severity: "safe", detail: `${host} matches the official domain for ${brand.toUpperCase()}.` });
          riskScore = Math.max(0, riskScore - 20);
        } else if (host.includes(brand)) {
          riskScore += 45;
          findings.push({
            label: `Brand Impersonation Detected (${brand.toUpperCase()})`,
            severity: "danger",
            detail: `"${host}" contains "${brand}" but is NOT an official domain (${officialDomains.join(", ")}).`,
          });
        }
      }

      // Real DNS A-Record Resolution
      try {
        const ips = await dns.resolve4(host);
        dnsResolved = ips.length > 0;
        ipAddresses = ips.slice(0, 3);
        findings.push({ label: "Live DNS Resolution", severity: "safe", detail: `Domain resolves to ${ipAddresses.join(", ")}.` });
      } catch {
        dnsResolved = false;
        riskScore += 20;
        findings.push({ label: "DNS Resolution Failed", severity: "warning", detail: `Domain "${host}" currently has no active DNS A-records (dead or unconfigured).` });
      }

      // Real RDAP Domain Registration Age Lookup (No API Key Needed!)
      try {
        const rdapRes = await fetchWithTimeout(`https://rdap.org/domain/${host}`, { headers: { Accept: "application/rdap+json" } }, 4000);
        if (rdapRes.ok) {
          const rdap = await rdapRes.json();
          const regEvent = Array.isArray(rdap.events) ? rdap.events.find((e: { eventAction?: string }) => e.eventAction === "registration") : null;
          if (regEvent?.eventDate) {
            const created = new Date(regEvent.eventDate);
            const days = Math.floor((Date.now() - created.getTime()) / (1000 * 60 * 60 * 24));
            domainAgeDays = days;
            if (days < 30) {
              riskScore += 32;
              findings.push({ label: "Newly Registered Domain", severity: "danger", detail: `Registered only ${days} days ago (${created.toISOString().slice(0, 10)}). Fresh domains are a primary phishing signal.` });
            } else if (days < 180) {
              riskScore += 12;
              findings.push({ label: "Young Domain Age", severity: "warning", detail: `Registered ${days} days ago (${created.toISOString().slice(0, 10)}). Verify sender identity carefully.` });
            } else {
              findings.push({ label: "Established Domain History", severity: "safe", detail: `Domain registered ${days.toLocaleString()} days ago (${created.toISOString().slice(0, 10)}).` });
            }
          }
        }
      } catch {}

      // Optional Live Google Safe Browsing API v4 Check
      const gsbKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
      if (gsbKey) {
        try {
          const gsbRes = await fetchWithTimeout(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${gsbKey}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              client: { clientId: "alghadeer-scamshield", clientVersion: "1.0.0" },
              threatInfo: {
                threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                platformTypes: ["ANY_PLATFORM"],
                threatEntryTypes: ["URL"],
                threatEntries: [{ url: finalUrl || inspectedUrl }],
              },
            }),
          }, 4000);
          if (gsbRes.ok) {
            const gsbData = await gsbRes.json();
            if (gsbData.matches && gsbData.matches.length > 0) {
              riskScore += 65;
              findings.push({ label: "Google Safe Browsing Threat Match", severity: "danger", detail: `Flagged by Google Safe Browsing as ${gsbData.matches[0].threatType}.` });
            } else {
              findings.push({ label: "Google Safe Browsing", severity: "safe", detail: "No active malware or phishing match in Google Safe Browsing." });
            }
          }
        } catch {}
      }
    }

    riskScore = Math.min(100, Math.max(0, riskScore));
    const verdict = riskScore >= 60 ? "HIGH RISK — LIKELY SCAM" : riskScore >= 25 ? "SUSPICIOUS — VERIFY CAREFULLY" : "LOW RISK — NO OBVIOUS THREATS";

    if (findings.length === 0) {
      findings.push({ label: "No Known Scam Triggers Found", severity: "safe", detail: "No phishing links, OTP requests, or common fraud phrases were detected. Still verify unknown senders." });
    }

    return NextResponse.json({
      verdict,
      riskScore,
      inspectedUrl,
      finalUrl,
      dnsResolved,
      ipAddresses,
      domainAgeDays,
      findings,
      checkedAt: new Date().toISOString(),
    });
  } catch {
    return NextResponse.json({ error: "Analysis failed. Please try again with a valid link or text message." }, { status: 500 });
  }
}

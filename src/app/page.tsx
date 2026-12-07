"use client";
import React, { useState, useEffect } from "react";
import {
  ShieldCheck, ShieldAlert, AlertTriangle, Search, Sun, Moon,
  Globe, Clock, Server, ExternalLink, PhoneCall, RefreshCw, Lock
} from "lucide-react";

interface Finding {
  label: string;
  severity: "safe" | "warning" | "danger";
  detail: string;
}

interface AnalysisResult {
  verdict: string;
  riskScore: number;
  inspectedUrl: string | null;
  finalUrl: string | null;
  dnsResolved: boolean | null;
  ipAddresses: string[];
  domainAgeDays: number | null;
  findings: Finding[];
  checkedAt: string;
}

const SAMPLES = [
  { label: "Fake Easypaisa Phishing", text: "Urgent: Your Easypaisa account will be blocked in 2 hours. Verify your 6-digit OTP now at http://easypaisa-kyc-verify.xyz/login" },
  { label: "Fake BISP 25,000 SMS", text: "Mubarak ho! Aapka Benazir Income Support BISP 25,000 inaam nikal aya hai. Verification code bhej kar claim karein." },
  { label: "Official SECP Link", text: "https://www.secp.gov.pk" },
];

export default function ScamShieldPage() {
  const [dark, setDark] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<AnalysisResult | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  const runScan = async (customInput?: string) => {
    const payload = (customInput ?? input).trim();
    if (!payload) return;
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input: payload }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Could not analyze input.");
      } else {
        setResult(data);
      }
    } catch {
      setError("Network error while reaching the live analysis server.");
    } finally {
      setLoading(false);
    }
  };

  const scoreColor = !result ? "#059669" : result.riskScore >= 60 ? "#dc2626" : result.riskScore >= 25 ? "#d97706" : "#059669";

  return (
    <div className="min-h-screen flex flex-col">
      {/* Top Official Banner */}
      <div className="bg-[#064E3B] text-white text-[11px] font-semibold py-2 px-4">
        <div className="max-w-5xl mx-auto flex flex-wrap justify-between items-center gap-2">
          <span>AL GHADEER SCAMSHIELD • Free Public Cyber-Safety Tool</span>
          <span className="font-mono opacity-90">Live Server-Side DNS + RDAP Domain Age + Redirect Unshortener</span>
        </div>
      </div>

      {/* Header */}
      <header className="sticky top-0 z-40 backdrop-blur-xl bg-white/85 dark:bg-[#050a0e]/85 border-b border-slate-200/70 dark:border-slate-800">
        <div className="max-w-5xl mx-auto px-5 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img src="/logo.png" alt="Al Ghadeer Logo" className="w-10 h-10 rounded-full object-contain" />
            <div>
              <h1 className="font-extrabold text-sm md:text-base leading-tight">Al Ghadeer ScamShield</h1>
              <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400">Real-Time Link &amp; Message Threat Analyzer</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <a href="https://alghadeer-web.vercel.app" target="_blank" rel="noreferrer" className="hidden sm:inline-flex items-center gap-1 text-xs font-bold text-emerald-700 dark:text-emerald-400 hover:underline">
              Al Ghadeer Digital <ExternalLink className="w-3.5 h-3.5" />
            </a>
            <button onClick={() => setDark(!dark)} aria-label="Toggle Theme" className="p-2 rounded-full border border-slate-300 dark:border-slate-700">
              {dark ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-700" />}
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-5 py-10 space-y-8">
        {/* Hero Input Card */}
        <section className="rounded-3xl bg-white dark:bg-[#0b131b] border border-slate-200 dark:border-slate-800 shadow-xl p-6 md:p-8 space-y-5">
          <div className="space-y-2">
            <div className="inline-flex items-center gap-2 text-xs font-mono font-extrabold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
              <Lock className="w-3.5 h-3.5" /> Real-Time Security Inspection
            </div>
            <h2 className="text-2xl md:text-4xl font-extrabold tracking-tight">Check any suspicious link, SMS, or WhatsApp DM before you click.</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
              Performs live server-side DNS lookup, RDAP domain registration age verification, redirect unshortening, brand typosquatting detection, and Pakistani/global fraud pattern analysis.
            </p>
          </div>

          <div className="space-y-3">
            <textarea
              rows={3}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Paste a suspicious URL (e.g. bit.ly/..., easypaisa-prize.xyz) or full WhatsApp / SMS message here..."
              className="w-full p-4 rounded-2xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-2">
                {SAMPLES.map((s) => (
                  <button
                    key={s.label}
                    type="button"
                    onClick={() => { setInput(s.text); runScan(s.text); }}
                    className="px-3 py-1.5 rounded-full text-xs font-semibold border border-slate-200 dark:border-slate-700 hover:border-emerald-500 transition"
                  >
                    Try: {s.label}
                  </button>
                ))}
              </div>
              <button
                onClick={() => runScan()}
                disabled={loading || !input.trim()}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-[#064E3B] hover:bg-emerald-800 disabled:opacity-50 text-white text-sm font-extrabold shadow-lg transition"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                {loading ? "Running Live Checks..." : "Analyze Now"}
              </button>
            </div>
            {error && <p className="text-xs font-bold text-rose-600">{error}</p>}
          </div>
        </section>

        {/* Live Technical Results */}
        {result && (
          <section className="animate-in space-y-5">
            <div className="rounded-3xl bg-white dark:bg-[#0b131b] border-2 p-6 md:p-8 shadow-xl space-y-6" style={{ borderColor: scoreColor }}>
              <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-3">
                  {result.riskScore >= 60 ? (
                    <ShieldAlert className="w-10 h-10 text-rose-600" />
                  ) : result.riskScore >= 25 ? (
                    <AlertTriangle className="w-10 h-10 text-amber-500" />
                  ) : (
                    <ShieldCheck className="w-10 h-10 text-emerald-600" />
                  )}
                  <div>
                    <div className="text-xs font-mono font-bold uppercase text-slate-500">Live Security Verdict</div>
                    <h3 className="text-xl md:text-2xl font-extrabold" style={{ color: scoreColor }}>{result.verdict}</h3>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-xs font-mono font-bold uppercase text-slate-500">Risk Score</div>
                  <div className="text-3xl font-mono font-extrabold" style={{ color: scoreColor }}>{result.riskScore} / 100</div>
                </div>
              </div>

              {/* Technical Telemetry Pills */}
              {result.inspectedUrl && (
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                    <div className="inline-flex items-center gap-1.5 font-bold text-slate-500 mb-1"><Globe className="w-3.5 h-3.5" /> Final Destination</div>
                    <div className="font-mono break-all font-semibold">{result.finalUrl || result.inspectedUrl}</div>
                  </div>
                  <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                    <div className="inline-flex items-center gap-1.5 font-bold text-slate-500 mb-1"><Server className="w-3.5 h-3.5" /> Live DNS A-Records</div>
                    <div className="font-mono font-semibold">{result.dnsResolved ? result.ipAddresses.join(", ") : "Unresolved / Dead Domain"}</div>
                  </div>
                  <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                    <div className="inline-flex items-center gap-1.5 font-bold text-slate-500 mb-1"><Clock className="w-3.5 h-3.5" /> RDAP Domain Age</div>
                    <div className="font-mono font-semibold">{result.domainAgeDays !== null ? `${result.domainAgeDays.toLocaleString()} days old` : "Not publicly listed in RDAP"}</div>
                  </div>
                </div>
              )}

              {/* Findings List */}
              <div className="space-y-2.5">
                <div className="text-xs font-mono font-extrabold uppercase tracking-wider text-slate-500">Detailed Technical Findings ({result.findings.length})</div>
                {result.findings.map((f, i) => (
                  <div key={i} className={`p-4 rounded-2xl border text-xs md:text-sm ${
                    f.severity === "danger" ? "bg-rose-50 dark:bg-rose-950/30 border-rose-200 dark:border-rose-900" :
                    f.severity === "warning" ? "bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-900" :
                    "bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900"
                  }`}>
                    <div className="font-extrabold">{f.label}</div>
                    <div className="opacity-85 mt-0.5">{f.detail}</div>
                  </div>
                ))}
              </div>

              {/* Official Reporting Channels */}
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                <span className="font-semibold text-slate-600 dark:text-slate-400">Targeted by cyber fraud in Pakistan? Save screenshots and report officially:</span>
                <div className="flex flex-wrap gap-2">
                  <a href="tel:1799" className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-600 text-white font-bold">
                    <PhoneCall className="w-3.5 h-3.5" /> NCCIA Helpline 1799
                  </a>
                  <a href="https://complaint.nccia.gov.pk" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 font-bold">
                    NCCIA Complaint Portal <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            </div>
          </section>
        )}
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b131b] py-6 px-5 text-xs text-slate-500">
        <div className="max-w-5xl mx-auto flex flex-wrap justify-between items-center gap-3">
          <div>&copy; 2026 <strong>AL GHADEER DIGITAL SERVICES (SMC-PRIVATE) LIMITED</strong>. All Rights Reserved.</div>
          <div className="font-mono">SECP CUIN: 0368510 • FBR NTN: K718254 • UNGM #1313250</div>
        </div>
      </footer>
    </div>
  );
}

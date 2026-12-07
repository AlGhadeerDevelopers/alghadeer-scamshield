# Al Ghadeer ScamShield — Real-Time Link & Scam Analyzer

Built by **AL GHADEER DIGITAL SERVICES (SMC-PRIVATE) LIMITED** (SECP CUIN: `0368510` | FBR NTN: `K718254`).

## Real Server-Side Security Checks (`/api/analyze`)
- Live DNS A-Record resolution (`node:dns/promises`)
- Live RDAP Domain Registration Age lookup (`rdap.org`)
- Live HTTP Redirect Unshortener (`bit.ly`, `tinyurl.com`, etc.)
- Brand Typosquatting & Punycode (`xn--`) Detection for Pakistani & Global Brands
- Bilingual Urdu/Roman Urdu/English Scam Message Pattern Engine
- Optional Google Safe Browsing API v4 integration via `GOOGLE_SAFE_BROWSING_KEY`

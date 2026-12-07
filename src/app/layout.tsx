import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Al Ghadeer ScamShield — Real-Time Link & Scam Message Analyzer",
  description: "Free real-time DNS, RDAP domain age, redirect unshortener, typosquatting, and Pakistani/Global scam message analyzer by AL GHADEER DIGITAL SERVICES (SMC-PRIVATE) LIMITED.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-[#f6f8f7] text-slate-900 dark:bg-[#050a0e] dark:text-slate-100 antialiased transition-colors duration-300">
        {children}
      </body>
    </html>
  );
}

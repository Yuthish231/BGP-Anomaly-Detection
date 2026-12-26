import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import Overview from "./pages/Overview";
import Incidents from "./pages/Incidents";
import IncidentDetail from "./pages/IncidentDetail";
import Graph from "./pages/Graph";
import Lookup from "./pages/Lookup";
import Models from "./pages/Models";
import Live from "./pages/Live";
import { HOSTED } from "./api";

const NAV = [
  ["/", "Overview"],
  ["/incidents", "Incidents"],
  ["/graph", "AS graph"],
  ["/lookup", "Lookup"],
  ["/live", "Real-time"],
  ["/models", "Models"],
];

function Logo() {
  return (
    <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden>
      <circle cx="13" cy="13" r="12" fill="none" stroke="currentColor" strokeOpacity="0.35" />
      <path d="M7 16 L12 8 L19 12 L15 19 Z" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
      <circle cx="7" cy="16" r="2" fill="currentColor" />
      <circle cx="12" cy="8" r="2" fill="currentColor" />
      <circle cx="19" cy="12" r="2.3" fill="#ec835a" />
      <circle cx="15" cy="19" r="2" fill="currentColor" />
    </svg>
  );
}

function ThemeToggle() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("theme") || "system";
    } catch {
      return "system";
    }
  });
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("theme", theme);
    } catch {
      /* storage unavailable */
    }
  }, [theme]);
  return (
    <select aria-label="Theme" value={theme} onChange={(e) => setTheme(e.target.value)}
            className="text-[13px]"
            style={{ background: "transparent", color: "var(--header-ink)", borderColor: "rgba(255,255,255,0.2)" }}>
      <option value="system">System theme</option>
      <option value="light">Light</option>
      <option value="dark">Dark</option>
    </select>
  );
}

export default function App() {
  return (
    <div className="min-h-screen">
      <header className="md:sticky top-0 z-20" style={{ background: "var(--header)", color: "var(--header-ink)" }}>
        <div className="mx-auto max-w-[1440px] px-4 flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5">
          <div className="flex items-center gap-2.5 whitespace-nowrap mr-auto md:mr-0">
            <Logo />
            <div className="leading-tight">
              <div className="font-semibold text-[15px]">BGP Anomaly Monitor</div>
              <div className="text-[11px]" style={{ opacity: 0.6 }}>ML + routing-policy detection</div>
            </div>
          </div>
          <nav className="flex flex-wrap gap-1 order-last w-full md:order-none md:w-auto md:flex-1">
            {NAV.map(([to, label]) => (
              <NavLink
                key={to}
                to={to}
                end={to === "/"}
                className="no-underline text-[14px] px-3 py-1.5 rounded-md"
                style={({ isActive }) => ({
                  color: "var(--header-ink)",
                  opacity: isActive ? 1 : 0.7,
                  background: isActive ? "rgba(255,255,255,0.12)" : "transparent",
                  fontWeight: isActive ? 600 : 400,
                })}
              >
                {label}
              </NavLink>
            ))}
          </nav>
          <ThemeToggle />
        </div>
      </header>
      {HOSTED && (
        <div className="border-b text-[13px] text-ink-2" style={{ background: "var(--surface-2)", borderColor: "var(--border)" }}>
          <div className="mx-auto max-w-[1440px] px-4 py-2">
            <strong>Read-only demo of a student project.</strong> It shows saved results from one day of public
            BGP data. Alerts are automatic and unverified: a network named here has not been shown to have done
            anything wrong.{" "}
            <a href="https://github.com/Yuthish231/BGP-Anomaly-Detection" className="text-accent">Source code</a>
          </div>
        </div>
      )}
      <main className="mx-auto max-w-[1440px] px-4 py-5">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/graph" element={<Graph />} />
          <Route path="/lookup" element={<Lookup />} />
          <Route path="/live" element={<Live />} />
          <Route path="/models" element={<Models />} />
        </Routes>
      </main>
      <footer className="mx-auto max-w-[1440px] px-4 pb-6 text-[12px] text-muted">
        Every alert is an indicator for investigation, not a confirmed attack.
      </footer>
    </div>
  );
}

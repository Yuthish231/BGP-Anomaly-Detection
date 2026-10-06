import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import Overview from "./pages/Overview";
import Incidents from "./pages/Incidents";
import IncidentDetail from "./pages/IncidentDetail";
import Lookup from "./pages/Lookup";
import Models from "./pages/Models";
import Live from "./pages/Live";

const NAV = [
  ["/", "Overview"],
  ["/incidents", "Incidents"],
  ["/lookup", "Prefix / AS lookup"],
  ["/live", "Real-time"],
  ["/models", "Models"],
];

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
    <select aria-label="Theme" value={theme} onChange={(e) => setTheme(e.target.value)} className="text-[13px]">
      <option value="system">System theme</option>
      <option value="light">Light</option>
      <option value="dark">Dark</option>
    </select>
  );
}

export default function App() {
  return (
    <div className="min-h-screen">
      <header className="border-b border-line bg-surface sticky top-0 z-10">
        <div className="mx-auto max-w-[1280px] px-4 flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5">
          <div className="font-semibold text-[15px] whitespace-nowrap">BGP Anomaly Monitor</div>
          <nav className="flex flex-wrap gap-1 flex-1">
            {NAV.map(([to, label]) => (
              <NavLink
                key={to}
                to={to}
                end={to === "/"}
                className={({ isActive }) =>
                  `no-underline text-[14px] px-2.5 py-1.5 rounded-md ${
                    isActive ? "bg-surface-2 text-ink font-medium" : "text-ink-2 hover:bg-surface-2"
                  }`
                }
              >
                {label}
              </NavLink>
            ))}
          </nav>
          <ThemeToggle />
        </div>
      </header>
      <main className="mx-auto max-w-[1280px] px-4 py-5">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/lookup" element={<Lookup />} />
          <Route path="/live" element={<Live />} />
          <Route path="/models" element={<Models />} />
        </Routes>
      </main>
      <footer className="mx-auto max-w-[1280px] px-4 pb-6 text-[12px] text-muted">
        Every alert is an indicator for investigation, not a confirmed attack.
      </footer>
    </div>
  );
}

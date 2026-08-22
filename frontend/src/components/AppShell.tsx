import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Clock3,
  FileSearch,
  HardDrive,
  LayoutDashboard,
  Menu,
  Network,
  Radar,
  Shield,
  X,
} from "lucide-react";
import { useAsync } from "../hooks/useAsync";
import { api } from "../services/api";
import { SeverityBadge } from "./ui";

const nav = [
  { to: "/", label: "Overview", icon: LayoutDashboard, short: "Home" },
  { to: "/risk", label: "Risk", icon: Radar, short: "Risk" },
  { to: "/processes", label: "Processes", icon: Activity, short: "Proc" },
  { to: "/detections", label: "Detections", icon: AlertTriangle, short: "Det" },
  { to: "/memory", label: "Memory", icon: HardDrive, short: "Mem" },
  { to: "/timeline", label: "Timeline", icon: Clock3, short: "Time" },
  { to: "/evidence", label: "Evidence", icon: FileSearch, short: "Evd" },
  { to: "/reports", label: "Reports", icon: Network, short: "Rpt" },
];

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <>
      {nav.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === "/"}
            onClick={onNavigate}
            className={({ isActive }) =>
              `flex min-h-11 items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition ${
                isActive
                  ? "bg-accent/15 font-medium text-accent"
                  : "text-muted hover:bg-panel-2 hover:text-text"
              }`
            }
          >
            <Icon className="h-4 w-4 shrink-0" strokeWidth={1.75} />
            <span>{item.label}</span>
          </NavLink>
        );
      })}
    </>
  );
}

export function AppShell() {
  const { data: health, error: healthError } = useAsync(() => api.health(), []);
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    document.body.style.overflow = menuOpen ? "hidden" : "";
    return () => {
      document.body.style.overflow = "";
    };
  }, [menuOpen]);

  const currentPage = nav.find(
    (n) => n.to === location.pathname || location.pathname.startsWith(`${n.to}/`),
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[280px_1fr]">
      {/* Mobile overlay */}
      {menuOpen ? (
        <button
          type="button"
          className="fixed inset-0 z-40 bg-ink/70 backdrop-blur-sm lg:hidden"
          aria-label="Close menu"
          onClick={() => setMenuOpen(false)}
        />
      ) : null}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-[min(100vw-3rem,280px)] flex-col border-r border-line bg-panel/98 backdrop-blur-xl transition-transform duration-300 ease-out lg:static lg:z-auto lg:w-auto lg:translate-x-0 ${
          menuOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="flex h-14 shrink-0 items-center gap-2 border-b border-line px-3 py-3 lg:px-5 lg:py-4">
          <div className="flex min-w-0 flex-1 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 lg:h-9 lg:w-9">
              <Shield className="h-4 w-4 text-accent lg:h-[18px] lg:w-[18px]" strokeWidth={1.75} />
            </div>
            <div className="min-w-0">
              <div className="truncate font-display text-sm font-bold tracking-[0.08em] text-text lg:text-base">
                MEMSHIELD
              </div>
              <div className="mt-0.5 hidden text-[9px] leading-snug uppercase tracking-[0.1em] text-muted xl:block">
                Memory Forensics & Anti-Forensics
              </div>
            </div>
          </div>
          <button
            type="button"
            className="shrink-0 rounded-lg p-1.5 text-muted hover:bg-panel-2 hover:text-text lg:hidden"
            onClick={() => setMenuOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          <NavItems onNavigate={() => setMenuOpen(false)} />
        </nav>

        <div className="border-t border-line px-4 py-4 text-xs text-muted">
          <div className="flex flex-wrap items-center gap-2">
            <span>API {health?.version ?? "…"}</span>
            {health ? (
              health.platform_supported ? (
                <span className="rounded bg-accent/10 px-1.5 py-0.5 text-[10px] text-accent">
                  Linux OK
                </span>
              ) : (
                <span className="rounded bg-warn/10 px-1.5 py-0.5 text-[10px] text-warn">
                  Limited
                </span>
              )
            ) : healthError ? (
              <span className="text-danger">Offline</span>
            ) : null}
          </div>
          <div className="mt-2 hidden lg:block">
            Platform: {health?.platform ?? "…"}
          </div>
        </div>
      </aside>

      {/* Main column */}
      <div className="flex min-h-screen min-w-0 flex-col">
        {/* Mobile top bar */}
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-3 border-b border-line bg-panel/90 px-4 backdrop-blur-md lg:hidden">
          <button
            type="button"
            className="rounded-lg border border-line p-2.5 text-text hover:border-accent/40 hover:text-accent"
            onClick={() => setMenuOpen(true)}
            aria-label="Open navigation"
          >
            <Menu className="h-5 w-5" />
          </button>
          <div className="min-w-0 flex-1">
            <div className="truncate font-display text-sm font-bold tracking-wide">
              {currentPage?.label ?? "MemShield"}
            </div>
            {health ? (
              <div className="truncate text-[10px] text-muted">{health.platform}</div>
            ) : null}
          </div>
          {health && !health.platform_supported ? (
            <SeverityBadge severity="MEDIUM" />
          ) : null}
        </header>

        <main className="mx-auto w-full max-w-[1600px] flex-1 px-4 py-5 pb-24 sm:px-6 sm:py-6 lg:px-8 lg:py-8 lg:pb-8">
          <Outlet />
        </main>

        {/* Mobile bottom nav — quick access to primary sections */}
        <nav
          className="sticky bottom-0 z-30 grid grid-cols-5 border-t border-line bg-panel/95 backdrop-blur-md lg:hidden"
          aria-label="Quick navigation"
        >
          {nav.slice(0, 5).map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex min-h-[52px] flex-col items-center justify-center gap-0.5 px-1 text-[10px] transition ${
                    isActive ? "text-accent" : "text-muted"
                  }`
                }
              >
                <Icon className="h-4 w-4" strokeWidth={1.75} />
                <span>{item.short}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>
    </div>
  );
}

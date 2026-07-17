import { NavLink } from "react-router-dom";
import clsx from "clsx";
import {
  LayoutDashboard, ShieldAlert, GitCompareArrows, ListTree, Boxes, LineChart, ShieldCheck,
} from "lucide-react";
import { useLiveData } from "../../context/DataContext";

const NAV_ITEMS = [
  { to: "/", label: "Accueil", icon: LayoutDashboard, protected: false },
  { to: "/alertes", label: "Alertes", icon: ShieldAlert, protected: true, countKey: "alerts" },
  { to: "/changements", label: "Changements", icon: GitCompareArrows, protected: true, countKey: "changes" },
  { to: "/reference", label: "Référence", icon: ListTree, protected: true },
  { to: "/twin", label: "Digital Twin", icon: Boxes, protected: true, countKey: "twin_pending" },
  { to: "/modele", label: "Modèle ML", icon: LineChart, protected: true },
];

export default function Sidebar() {
  const { data } = useLiveData();
  const connected = data?.connection?.connected;

  return (
    <aside className="fixed inset-y-0 left-0 z-20 hidden w-64 flex-col border-r border-white/[0.06] bg-ink-950/80 px-4 py-6 backdrop-blur-md lg:flex">
      <div className="mb-8 flex items-center gap-2.5 px-2">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-gold-300 to-gold-600 shadow-gold">
          <ShieldCheck size={18} className="text-ink-950" strokeWidth={2.5} />
        </div>
        <div>
          <p className="luxury-heading text-[15px] leading-none">SDIFR</p>
          <p className="mt-1 text-[10px] uppercase tracking-[0.16em] text-slate-500">Firewall Intelligence</p>
        </div>
      </div>

      <nav className="flex flex-1 flex-col gap-1">
        {NAV_ITEMS.map(({ to, label, icon: Icon, protected: isProtected, countKey }) => {
          const disabled = isProtected && !connected;
          const count = countKey && data?.[countKey] ? data[countKey].length : 0;
          return (
            <NavLink
              key={to}
              to={disabled ? "#" : to}
              onClick={(e) => disabled && e.preventDefault()}
              className={({ isActive }) =>
                clsx(
                  "group flex items-center justify-between rounded-xl px-3 py-2.5 text-sm font-medium transition-colors",
                  disabled && "cursor-not-allowed opacity-35",
                  !disabled && isActive && "bg-white/[0.06] text-gold-200",
                  !disabled && !isActive && "text-slate-400 hover:bg-white/[0.03] hover:text-slate-200"
                )
              }
            >
              <span className="flex items-center gap-2.5">
                <Icon size={16} strokeWidth={2} />
                {label}
              </span>
              {count > 0 && (
                <span className="rounded-full bg-severity-critiqueBg px-1.5 py-0.5 text-[10px] font-bold text-severity-critique">
                  {count}
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      <div className="mt-auto rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-3">
        <p className="text-[11px] leading-relaxed text-slate-500">
          Digital twin validé contre le moteur PAN-OS réel. Auto-remédiation désactivée par défaut.
        </p>
      </div>
    </aside>
  );
}

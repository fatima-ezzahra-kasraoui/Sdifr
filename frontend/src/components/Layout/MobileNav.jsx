import { NavLink } from "react-router-dom";
import clsx from "clsx";
import { LayoutDashboard, ShieldAlert, GitCompareArrows, ListTree, Boxes, LineChart } from "lucide-react";
import { useLiveData } from "../../context/DataContext";

const ITEMS = [
  { to: "/", label: "Accueil", icon: LayoutDashboard, protected: false },
  { to: "/alertes", label: "Alertes", icon: ShieldAlert, protected: true },
  { to: "/changements", label: "Diffs", icon: GitCompareArrows, protected: true },
  { to: "/reference", label: "Règles", icon: ListTree, protected: true },
  { to: "/twin", label: "Twin", icon: Boxes, protected: true },
  { to: "/modele", label: "ML", icon: LineChart, protected: true },
];

export default function MobileNav() {
  const { data } = useLiveData();
  const connected = data?.connection?.connected;

  return (
    <nav className="fixed inset-x-0 bottom-0 z-20 flex justify-around border-t border-white/[0.06] bg-ink-950/95 py-2 backdrop-blur-md lg:hidden">
      {ITEMS.map(({ to, label, icon: Icon, protected: isProtected }) => {
        const disabled = isProtected && !connected;
        return (
          <NavLink
            key={to}
            to={disabled ? "#" : to}
            onClick={(e) => disabled && e.preventDefault()}
            className={({ isActive }) =>
              clsx(
                "flex flex-col items-center gap-0.5 px-2 py-1 text-[10px] font-medium",
                disabled && "opacity-30",
                !disabled && isActive ? "text-gold-300" : "text-slate-500"
              )
            }
          >
            <Icon size={18} strokeWidth={2} />
            {label}
          </NavLink>
        );
      })}
    </nav>
  );
}

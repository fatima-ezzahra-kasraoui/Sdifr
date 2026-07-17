import clsx from "clsx";
import { AlertOctagon, AlertTriangle, AlertCircle, CheckCircle2, HelpCircle } from "lucide-react";

const CONFIG = {
  CRITIQUE: {
    label: "Critique",
    text: "text-severity-critique",
    bg: "bg-severity-critiqueBg",
    ring: "ring-severity-critique/30",
    Icon: AlertOctagon,
  },
  ELEVEE: {
    label: "Élevée",
    text: "text-severity-elevee",
    bg: "bg-severity-eleveeBg",
    ring: "ring-severity-elevee/30",
    Icon: AlertTriangle,
  },
  MOYENNE: {
    label: "Moyenne",
    text: "text-severity-moyenne",
    bg: "bg-severity-moyenneBg",
    ring: "ring-severity-moyenne/30",
    Icon: AlertCircle,
  },
  FAIBLE: {
    label: "Faible",
    text: "text-severity-faible",
    bg: "bg-severity-faibleBg",
    ring: "ring-severity-faible/30",
    Icon: CheckCircle2,
  },
  ERREUR: {
    label: "Erreur",
    text: "text-slate-400",
    bg: "bg-white/5",
    ring: "ring-white/10",
    Icon: HelpCircle,
  },
};

export default function SeverityBadge({ severity, size = "md", showIcon = true }) {
  const cfg = CONFIG[severity] || CONFIG.ERREUR;
  const { Icon } = cfg;
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-full font-semibold ring-1",
        cfg.bg,
        cfg.text,
        cfg.ring,
        size === "sm" ? "px-2 py-0.5 text-[11px]" : "px-2.5 py-1 text-xs"
      )}
    >
      {showIcon && <Icon size={size === "sm" ? 12 : 13} strokeWidth={2.5} />}
      {cfg.label}
    </span>
  );
}

export function severityColor(severity) {
  return (CONFIG[severity] || CONFIG.ERREUR).text;
}

export const SEVERITY_ORDER = ["CRITIQUE", "ELEVEE", "MOYENNE", "FAIBLE", "ERREUR"];
export const SEVERITY_HEX = {
  CRITIQUE: "#E5484D",
  ELEVEE: "#F0A24F",
  MOYENNE: "#E3C155",
  FAIBLE: "#4CC38A",
  ERREUR: "#64748B",
};

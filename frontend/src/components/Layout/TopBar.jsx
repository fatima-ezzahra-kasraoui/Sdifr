import { useState } from "react";
import clsx from "clsx";
import { Wifi, WifiOff, RadioTower, LogOut, RefreshCcw } from "lucide-react";
import { useLiveData } from "../../context/DataContext";
import { useAuth } from "../../context/AuthContext";
import { disconnectFirewall } from "../../api/client";

function timeAgo(date) {
  if (!date) return "—";
  const s = Math.round((Date.now() - date.getTime()) / 1000);
  if (s < 5) return "à l'instant";
  if (s < 60) return `il y a ${s}s`;
  return `il y a ${Math.round(s / 60)} min`;
}

export default function TopBar({ title, subtitle }) {
  const { data, connectionMode, lastUpdated, refreshNow } = useLiveData();
  const { authRequired, logout } = useAuth();
  const [disconnecting, setDisconnecting] = useState(false);

  const connected = data?.connection?.connected;
  const demo = data?.connection?.demo;

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await disconnectFirewall();
      await refreshNow();
    } finally {
      setDisconnecting(false);
    }
  };

  return (
    <header className="sticky top-0 z-10 flex flex-col gap-4 border-b border-white/[0.06] bg-ink-950/70 px-6 py-5 backdrop-blur-md sm:flex-row sm:items-center sm:justify-between">
      <div>
        <p className="eyebrow">SDIFR · Surveillance temps réel</p>
        <h1 className="luxury-heading mt-1 text-2xl">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-500">{subtitle}</p>}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.02] px-3 py-1.5 text-xs text-slate-400">
          {connectionMode === "sse" ? (
            <RadioTower size={13} className="live-dot text-severity-faible" />
          ) : connectionMode === "polling" ? (
            <Wifi size={13} className="text-gold-300" />
          ) : (
            <WifiOff size={13} className="text-slate-600" />
          )}
          <span>
            {connectionMode === "sse" ? "Direct (SSE)" : connectionMode === "polling" ? "Rafraîchissement 8s" : "Hors ligne"}
          </span>
          <span className="text-slate-600">·</span>
          <span>{timeAgo(lastUpdated)}</span>
        </div>

        <button onClick={refreshNow} className="btn-ghost !px-3 !py-1.5 text-xs" title="Rafraîchir maintenant">
          <RefreshCcw size={13} />
        </button>

        {connected && (
          <div
            className={clsx(
              "flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium",
              demo ? "border-gold-400/30 bg-gold-400/10 text-gold-200" : "border-severity-faible/30 bg-severity-faibleBg text-severity-faible"
            )}
          >
            <span className={clsx("h-1.5 w-1.5 rounded-full", demo ? "bg-gold-300" : "bg-severity-faible live-dot")} />
            {demo ? "Mode démo" : data?.connection?.host}
            <button onClick={handleDisconnect} disabled={disconnecting} className="ml-1 text-slate-400 hover:text-slate-200">
              <LogOut size={12} />
            </button>
          </div>
        )}

        {authRequired && (
          <button onClick={logout} className="btn-ghost !px-3 !py-1.5 text-xs">
            Se déconnecter
          </button>
        )}
      </div>
    </header>
  );
}

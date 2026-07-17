import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import Layout from "../components/Layout/Layout";
import SeverityBadge from "../components/Badges/SeverityBadge";
import RuleDiff from "../components/DiffView/RuleDiff";
import { useLiveData } from "../context/DataContext";

const TYPE_LABELS = {
  RULE_ADDED: "Règle ajoutée",
  RULE_REMOVED: "Règle supprimée",
  RULE_MODIFIED: "Règle modifiée",
};

export default function Alerts() {
  const { data } = useLiveData();
  const [expanded, setExpanded] = useState(null);

  if (!data?.ready) {
    return (
      <Layout title="Alertes">
        <p className="text-sm text-slate-500">Aucune donnée disponible pour le moment.</p>
      </Layout>
    );
  }

  const alerts = data.alerts;

  return (
    <Layout title="Alertes" subtitle={`${alerts.length} alerte(s) de sévérité élevée ou critique`}>
      {alerts.length === 0 ? (
        <div className="glass-card flex flex-col items-center gap-2 p-12 text-center">
          <ShieldAlert size={28} className="text-severity-faible" />
          <p className="text-sm text-slate-400">Aucune alerte active. La configuration est conforme à la référence.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((alert) => {
            const key = `${alert.type}-${alert.uuid}`;
            const isOpen = expanded === key;
            return (
              <div key={key} className="glass-card overflow-hidden">
                <button
                  onClick={() => setExpanded(isOpen ? null : key)}
                  className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left"
                >
                  <div className="flex items-center gap-3">
                    <SeverityBadge severity={alert.severity_predite} />
                    <div>
                      <p className="text-sm font-medium text-slate-200">{alert.rule_name}</p>
                      <p className="text-xs text-slate-500">
                        {TYPE_LABELS[alert.type] || alert.type} · {alert.scoring_method === "ml" ? "Scoring ML" : "Règles manuelles"}
                        {alert.confidence != null && ` · confiance ${(alert.confidence * 100).toFixed(0)}%`}
                      </p>
                    </div>
                  </div>
                  <span className="text-xs font-mono text-slate-600">{alert.uuid}</span>
                </button>
                {isOpen && (
                  <div className="border-t border-white/[0.06] px-5 py-4">
                    <RuleDiff change={alert} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Layout>
  );
}

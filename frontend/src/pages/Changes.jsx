import { useState, Fragment } from "react";
import { GitCompareArrows } from "lucide-react";
import Layout from "../components/Layout/Layout";
import SeverityBadge from "../components/Badges/SeverityBadge";
import RuleDiff from "../components/DiffView/RuleDiff";
import { useLiveData } from "../context/DataContext";

const TYPE_LABELS = {
  RULE_ADDED: "Ajoutée",
  RULE_REMOVED: "Supprimée",
  RULE_MODIFIED: "Modifiée",
};

export default function Changes() {
  const { data } = useLiveData();
  const [expanded, setExpanded] = useState(null);

  if (!data?.ready) {
    return (
      <Layout title="Changements">
        <p className="text-sm text-slate-500">Aucune donnée disponible pour le moment.</p>
      </Layout>
    );
  }

  const changes = data.changes;

  return (
    <Layout title="Changements détectés" subtitle="Tous les écarts entre l'état de référence et l'état courant">
      {changes.length === 0 ? (
        <div className="glass-card flex flex-col items-center gap-2 p-12 text-center">
          <GitCompareArrows size={28} className="text-slate-600" />
          <p className="text-sm text-slate-400">Aucun changement détecté depuis la dernière référence.</p>
        </div>
      ) : (
        <div className="glass-card overflow-hidden">
          <table className="table-luxury">
            <thead>
              <tr>
                <th>Règle</th>
                <th>Type</th>
                <th>Sévérité</th>
                <th>Détecté à</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {changes.map((c) => {
                const key = `${c.type}-${c.uuid}`;
                const isOpen = expanded === key;
                return (
                  <Fragment key={key}>
                    <tr className="cursor-pointer" onClick={() => setExpanded(isOpen ? null : key)}>
                      <td className="font-medium text-slate-200">{c.rule_name}</td>
                      <td>{TYPE_LABELS[c.type] || c.type}</td>
                      <td>
                        <SeverityBadge severity={c.severity_predite} size="sm" />
                      </td>
                      <td className="font-mono text-xs text-slate-500">
                        {c.detected_at ? new Date(c.detected_at).toLocaleString("fr-FR") : "—"}
                      </td>
                      <td className="text-right text-xs text-gold-300">{isOpen ? "Réduire" : "Détail"}</td>
                    </tr>
                    {isOpen && (
                      <tr>
                        <td colSpan={5} className="!border-none bg-white/[0.015] px-4 pb-4">
                          <RuleDiff change={c} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Layout>
  );
}

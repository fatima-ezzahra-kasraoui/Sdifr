import { useState } from "react";
import { Search } from "lucide-react";
import Layout from "../components/Layout/Layout";
import SeverityBadge from "../components/Badges/SeverityBadge";
import SeverityDistributionChart from "../components/Charts/SeverityDistributionChart";
import { useLiveData } from "../context/DataContext";

export default function Reference() {
  const { data } = useLiveData();
  const [query, setQuery] = useState("");

  if (!data?.ready) {
    return (
      <Layout title="Référence">
        <p className="text-sm text-slate-500">Aucune donnée disponible pour le moment.</p>
      </Layout>
    );
  }

  const rules = data.reference_rules.filter((r) =>
    r.name.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <Layout title="Rulebase de référence" subtitle={`${data.reference_rule_count} règle(s) — snapshot du ${new Date(data.reference_timestamp).toLocaleString("fr-FR")}`}>
      <div className="mb-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="glass-card p-6 lg:col-span-1">
          <h3 className="luxury-heading mb-1 text-base">Répartition</h3>
          <p className="mb-4 text-xs text-slate-500">Sévérité prédite par le modèle ML</p>
          <SeverityDistributionChart items={data.reference_rules} />
        </div>

        <div className="glass-card overflow-hidden lg:col-span-2">
          <div className="flex items-center gap-2 border-b border-white/[0.06] px-4 py-3">
            <Search size={14} className="text-slate-600" />
            <input
              className="w-full bg-transparent text-sm text-slate-300 placeholder:text-slate-600 focus:outline-none"
              placeholder="Rechercher une règle..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="max-h-[420px] overflow-y-auto">
            <table className="table-luxury">
              <thead>
                <tr>
                  <th>Nom</th>
                  <th>Zones</th>
                  <th>Action</th>
                  <th>Sévérité</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.uuid}>
                    <td className="font-medium text-slate-200">{r.name}</td>
                    <td className="font-mono text-xs text-slate-500">
                      {(r.from_zone || []).join(",")} → {(r.to_zone || []).join(",")}
                    </td>
                    <td className="capitalize">{r.action}</td>
                    <td>
                      <SeverityBadge severity={r.severity_predite} size="sm" />
                      {r.confidence != null && (
                        <span className="ml-2 text-[11px] text-slate-600">{(r.confidence * 100).toFixed(0)}%</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </Layout>
  );
}

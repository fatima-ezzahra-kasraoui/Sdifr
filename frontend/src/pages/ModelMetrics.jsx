import { useEffect, useState } from "react";
import { LineChart as LineChartIcon, Info } from "lucide-react";
import Layout from "../components/Layout/Layout";
import ModelDriftChart from "../components/Charts/ModelDriftChart";
import { fetchModelMetrics } from "../api/client";

export default function ModelMetrics() {
  const [history, setHistory] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchModelMetrics()
      .then((d) => setHistory(d.history))
      .catch(() => setError("Impossible de charger l'historique des métriques."));
  }, []);

  const latest = history && history.length > 0 ? history[history.length - 1] : null;

  return (
    <Layout title="Modèle de scoring ML" subtitle="Historique d'entraînement — suivi de la dérive dans le temps (F3b)">
      <div className="mb-6 glass-card p-6">
        <div className="mb-4 flex items-center gap-2">
          <LineChartIcon size={16} className="text-gold-300" />
          <h3 className="luxury-heading text-lg">Évolution des performances</h3>
        </div>
        {error && <p className="text-sm text-severity-critique">{error}</p>}
        {history && <ModelDriftChart history={history} />}
      </div>

      {latest && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <MetricCard label="Dernier entraînement" value={new Date(latest.trained_at).toLocaleString("fr-FR")} />
          <MetricCard label="Encodage" value={latest.encoding === "onehot" ? "One-hot" : "Label"} />
          <MetricCard label="Exemples d'entraînement" value={latest.n_samples} />
          <MetricCard label="Accuracy (holdout 80/20)" value={`${(latest.holdout_split.accuracy * 100).toFixed(1)}%`} />
          <MetricCard
            label="F1 macro (k-fold CV)"
            value={`${(latest.cross_validation.f1_macro.mean * 100).toFixed(1)}% ± ${(latest.cross_validation.f1_macro.std * 100).toFixed(1)}`}
          />
          <MetricCard label="Plis de validation croisée" value={latest.cross_validation.folds} />
        </div>
      )}

      <div className="mt-6 flex items-start gap-3 rounded-xl border border-gold-400/20 bg-gold-400/[0.04] p-4 text-xs leading-relaxed text-slate-400">
        <Info size={15} className="mt-0.5 shrink-0 text-gold-300" />
        <p>
          Limite connue : ce modèle est entraîné sur un dataset labellisé à partir des mêmes règles
          manuelles que la fonction de sévérité de repli (<code className="text-gold-200">compute_severity()</code>).
          Il apprend donc à généraliser ces règles plutôt qu'à découvrir un signal totalement indépendant.
          Une vraie validation de généralisation nécessiterait un jeu de test annoté séparément.
        </p>
      </div>
    </Layout>
  );
}

function MetricCard({ label, value }) {
  return (
    <div className="glass-card p-5">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="luxury-heading mt-1 text-xl">{value}</p>
    </div>
  );
}

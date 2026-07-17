import { ShieldAlert, GitCompareArrows, ListTree, Boxes, ArrowRight } from "lucide-react";
import { Link } from "react-router-dom";
import Layout from "../components/Layout/Layout";
import ConnectForm from "../components/ConnectForm";
import SeverityDistributionChart from "../components/Charts/SeverityDistributionChart";
import AlertsTimelineChart from "../components/Charts/AlertsTimelineChart";
import { useLiveData } from "../context/DataContext";

function StatCard({ icon: Icon, label, value, tone, to }) {
  const content = (
    <div className="glass-card group flex items-center justify-between p-5 transition hover:border-gold-400/25">
      <div>
        <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
        <p className="luxury-heading mt-1 text-3xl">{value}</p>
      </div>
      <div className={`flex h-11 w-11 items-center justify-center rounded-xl ${tone}`}>
        <Icon size={20} strokeWidth={2} />
      </div>
    </div>
  );
  return to ? <Link to={to}>{content}</Link> : content;
}

export default function Home() {
  const { data } = useLiveData();
  const ready = data?.ready;
  const connected = data?.connection?.connected;

  return (
    <Layout title="Vue d'ensemble" subtitle="Surveillance et détection intelligente des dérives de firewall">
      {!connected && (
        <div className="mb-8 max-w-xl">
          <ConnectForm />
        </div>
      )}

      {connected && !ready && (
        <div className="glass-card p-6 text-sm text-slate-400">{data?.error || "Récupération de l'état initial en cours…"}</div>
      )}

      {ready && (
        <>
          <div className="mb-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard icon={ShieldAlert} label="Alertes actives" value={data.alerts.length} tone="bg-severity-critiqueBg text-severity-critique" to="/alertes" />
            <StatCard icon={GitCompareArrows} label="Changements détectés" value={data.changes.length} tone="bg-gold-400/10 text-gold-300" to="/changements" />
            <StatCard icon={ListTree} label="Règles en référence" value={data.reference_rule_count} tone="bg-white/5 text-slate-300" to="/reference" />
            <StatCard icon={Boxes} label="Propositions du Twin" value={data.twin_pending.length} tone="bg-severity-faibleBg text-severity-faible" to="/twin" />
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="glass-card p-6">
              <h3 className="luxury-heading mb-1 text-base">Répartition des sévérités</h3>
              <p className="mb-4 text-xs text-slate-500">Règles de référence, classées par le modèle ML</p>
              <SeverityDistributionChart items={data.reference_rules} />
            </div>
            <div className="glass-card p-6">
              <h3 className="luxury-heading mb-1 text-base">Timeline des évènements</h3>
              <p className="mb-4 text-xs text-slate-500">Changements détectés par heure</p>
              <AlertsTimelineChart changes={data.changes} />
            </div>
          </div>

          {data.alerts.length > 0 && (
            <div className="mt-6">
              <Link to="/alertes" className="glass-card flex items-center justify-between p-4 text-sm hover:border-severity-critique/30">
                <span className="text-severity-critique">
                  {data.alerts.length} alerte(s) nécessitent ton attention — la plus critique :{" "}
                  <strong>{data.alerts[0].rule_name}</strong>
                </span>
                <ArrowRight size={16} className="text-severity-critique" />
              </Link>
            </div>
          )}
        </>
      )}
    </Layout>
  );
}

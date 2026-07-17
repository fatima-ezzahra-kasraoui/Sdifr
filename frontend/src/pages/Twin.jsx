import { useState } from "react";
import { Boxes, Plus, Check, X, RotateCcw } from "lucide-react";
import Layout from "../components/Layout/Layout";
import SeverityBadge from "../components/Badges/SeverityBadge";
import RuleDiff from "../components/DiffView/RuleDiff";
import { addTwinRule, decideTwinChange, resetTwin } from "../api/client";
import { useLiveData } from "../context/DataContext";

const EMPTY_FORM = {
  name: "", action: "allow", from_zone: "untrust", to_zone: "trust",
  source: "any", destination: "any", application: "any", service: "any", disabled: false,
};

export default function Twin() {
  const { data, refreshNow } = useLiveData();
  const [form, setForm] = useState(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [lastImpact, setLastImpact] = useState(null);
  const [error, setError] = useState(null);
  const [decidingId, setDecidingId] = useState(null);

  const set = (field) => (e) => setForm({ ...form, [field]: e.target.value });

  const submit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const result = await addTwinRule(form);
      setLastImpact(result);
      await refreshNow();
      setForm(EMPTY_FORM);
    } catch (err) {
      setError(err.response?.data?.detail || "Échec de la simulation.");
    } finally {
      setSubmitting(false);
    }
  };

  const decide = async (changeId, decision) => {
    setDecidingId(changeId);
    try {
      await decideTwinChange(changeId, decision);
      await refreshNow();
    } finally {
      setDecidingId(null);
    }
  };

  const doReset = async () => {
    await resetTwin();
    setLastImpact(null);
    await refreshNow();
  };

  const pending = data?.twin_pending || [];

  return (
    <Layout title="Digital Twin" subtitle="Simule une nouvelle règle avant de la déployer sur le vrai firewall">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        <div className="glass-card p-6 lg:col-span-2">
          <div className="mb-5 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Boxes size={16} className="text-gold-300" />
              <h3 className="luxury-heading text-lg">Nouvelle règle simulée</h3>
            </div>
            <button onClick={doReset} className="btn-ghost !px-2.5 !py-1.5 text-xs" title="Réinitialiser le twin">
              <RotateCcw size={13} />
            </button>
          </div>

          <form onSubmit={submit} className="space-y-3">
            <div>
              <label className="mb-1 block text-xs text-slate-500">Nom de la règle</label>
              <input className="input-field" value={form.name} onChange={set("name")} placeholder="tmp_debug_access" required />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs text-slate-500">Zone source</label>
                <input className="input-field" value={form.from_zone} onChange={set("from_zone")} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500">Zone destination</label>
                <input className="input-field" value={form.to_zone} onChange={set("to_zone")} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs text-slate-500">Source</label>
                <input className="input-field" value={form.source} onChange={set("source")} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500">Destination</label>
                <input className="input-field" value={form.destination} onChange={set("destination")} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs text-slate-500">Application</label>
                <input className="input-field" value={form.application} onChange={set("application")} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500">Service</label>
                <input className="input-field" value={form.service} onChange={set("service")} />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500">Action</label>
              <select className="input-field" value={form.action} onChange={set("action")}>
                <option value="allow">allow</option>
                <option value="deny">deny</option>
              </select>
            </div>
            <button type="submit" disabled={submitting || !form.name} className="btn-primary w-full">
              <Plus size={14} />
              {submitting ? "Simulation..." : "Simuler l'impact"}
            </button>
          </form>

          {error && (
            <p className="mt-4 rounded-lg border border-severity-critique/25 bg-severity-critiqueBg px-3 py-2 text-xs text-severity-critique">
              {error}
            </p>
          )}

          {lastImpact && (
            <div className="mt-5 border-t border-white/[0.06] pt-5">
              <p className="mb-2 text-xs uppercase tracking-wide text-slate-500">Résultat de la simulation</p>
              {lastImpact.impact ? (
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={lastImpact.impact.severity_predite} />
                  <span className="text-xs text-slate-500">
                    confiance {(lastImpact.impact.confidence * 100).toFixed(0)}%
                  </span>
                </div>
              ) : (
                <p className="text-xs text-slate-500">Aucun impact significatif détecté (twin identique à la référence).</p>
              )}
            </div>
          )}
        </div>

        <div className="lg:col-span-3">
          <h3 className="luxury-heading mb-4 text-lg">Propositions en attente ({pending.length})</h3>
          {pending.length === 0 ? (
            <div className="glass-card flex flex-col items-center gap-2 p-12 text-center">
              <Boxes size={28} className="text-slate-600" />
              <p className="text-sm text-slate-400">Aucune proposition en attente de validation.</p>
            </div>
          ) : (
            <div className="space-y-3">
              {pending.map((p) => (
                <div key={p.change_id} className="glass-card p-5">
                  <div className="mb-3 flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <SeverityBadge severity={p.severity_predite} />
                      <span className="text-sm font-medium text-slate-200">{p.rule_name}</span>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => decide(p.change_id, "APPROUVE")}
                        disabled={decidingId === p.change_id}
                        className="btn-success-ghost"
                      >
                        <Check size={13} /> Approuver
                      </button>
                      <button
                        onClick={() => decide(p.change_id, "REJETE")}
                        disabled={decidingId === p.change_id}
                        className="btn-danger-ghost"
                      >
                        <X size={13} /> Rejeter
                      </button>
                    </div>
                  </div>
                  <RuleDiff change={p} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}

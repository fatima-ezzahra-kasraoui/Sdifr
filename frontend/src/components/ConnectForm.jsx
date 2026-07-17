import { useState } from "react";
import { PlugZap, Sparkles } from "lucide-react";
import { connectFirewall } from "../api/client";
import { useLiveData } from "../context/DataContext";

export default function ConnectForm() {
  const { refreshNow } = useLiveData();
  const [host, setHost] = useState("");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await connectFirewall({ host, username, password, demo: false });
      await refreshNow();
    } catch (err) {
      setError(err.response?.data?.detail || "Échec de la connexion.");
    } finally {
      setLoading(false);
    }
  };

  const launchDemo = async () => {
    setError(null);
    setDemoLoading(true);
    try {
      await connectFirewall({ host: "", username: "", password: "", demo: true });
      await refreshNow();
    } catch (err) {
      setError(err.response?.data?.detail || "Échec de l'activation du mode démo.");
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="glass-card p-6">
      <div className="mb-5 flex items-center gap-2">
        <PlugZap size={16} className="text-gold-300" />
        <h3 className="luxury-heading text-lg">Se connecter à un firewall</h3>
      </div>

      <form onSubmit={submit} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs text-slate-500">Adresse du firewall (PAN-OS)</label>
          <input className="input-field" placeholder="192.168.0.163" value={host} onChange={(e) => setHost(e.target.value)} />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500">Utilisateur</label>
          <input className="input-field" value={username} onChange={(e) => setUsername(e.target.value)} />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500">Mot de passe</label>
          <input className="input-field" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </div>
        <div className="sm:col-span-2 mt-1 flex flex-wrap items-center gap-3">
          <button type="submit" disabled={loading || !host || !password} className="btn-primary">
            {loading ? "Connexion..." : "Se connecter"}
          </button>
          <span className="text-xs text-slate-600">ou</span>
          <button type="button" onClick={launchDemo} disabled={demoLoading} className="btn-ghost">
            <Sparkles size={14} className="text-gold-300" />
            {demoLoading ? "Activation..." : "Lancer le mode démo"}
          </button>
        </div>
      </form>

      {error && (
        <p className="mt-4 rounded-lg border border-severity-critique/25 bg-severity-critiqueBg px-3 py-2 text-xs text-severity-critique">
          {error}
        </p>
      )}

      <p className="mt-4 text-xs leading-relaxed text-slate-600">
        Le mode démo rejoue des snapshots enregistrés (aucun accès à un vrai firewall requis) et fait
        apparaître une dérive simulée après quelques secondes, pour illustrer la détection en direct.
      </p>
    </div>
  );
}

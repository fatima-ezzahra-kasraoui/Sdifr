import { useState } from "react";
import { ShieldCheck, KeyRound } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function LoginGate() {
  const { login, error: authError } = useAuth();
  const [apiKey, setApiKey] = useState("");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await login(apiKey);
    } catch (err) {
      setError(err.response?.data?.detail || "Clé d'accès invalide.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="glass-card w-full max-w-sm p-8">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-gold-300 to-gold-600 shadow-gold">
            <ShieldCheck size={22} className="text-ink-950" strokeWidth={2.5} />
          </div>
          <h1 className="luxury-heading text-xl">Accès sécurisé SDIFR</h1>
          <p className="mt-2 text-sm text-slate-500">
            Cette instance exige une clé d'accès. Renseigne la clé configurée côté backend (SDIFR_API_KEY).
          </p>
        </div>

        <form onSubmit={submit} className="space-y-3">
          <div className="relative">
            <KeyRound size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-600" />
            <input
              type="password"
              className="input-field pl-9"
              placeholder="Clé d'accès"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              autoFocus
            />
          </div>
          <button type="submit" disabled={loading || !apiKey} className="btn-primary w-full">
            {loading ? "Vérification..." : "Entrer"}
          </button>
        </form>

        {(error || authError) && (
          <p className="mt-4 rounded-lg border border-severity-critique/25 bg-severity-critiqueBg px-3 py-2 text-center text-xs text-severity-critique">
            {error || authError}
          </p>
        )}
      </div>
    </div>
  );
}

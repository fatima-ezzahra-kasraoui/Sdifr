import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts";

export default function ModelDriftChart({ history }) {
  const data = (history || []).map((entry) => ({
    trained_at: new Date(entry.trained_at).toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }),
    accuracy: entry.holdout_split?.accuracy,
    f1_macro_cv: entry.cross_validation?.f1_macro?.mean,
    encoding: entry.encoding,
  }));

  if (data.length === 0) {
    return <div className="flex h-[240px] items-center justify-center text-sm text-slate-600">Aucun entraînement enregistré pour le moment</div>;
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <LineChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
        <XAxis dataKey="trained_at" tick={{ fill: "#64748B", fontSize: 10 }} axisLine={{ stroke: "rgba(255,255,255,0.08)" }} tickLine={false} />
        <YAxis domain={[0, 1]} tick={{ fill: "#64748B", fontSize: 11 }} axisLine={false} tickLine={false} width={36} />
        <Tooltip
          contentStyle={{ background: "#0F131B", border: "1px solid rgba(255,255,255,0.08)", borderRadius: 10, fontSize: 12 }}
        />
        <Legend formatter={(value) => <span className="text-xs text-slate-400">{value}</span>} />
        <Line type="monotone" dataKey="accuracy" name="Accuracy (holdout 80/20)" stroke="#CBA043" strokeWidth={2} dot={{ r: 3 }} />
        <Line type="monotone" dataKey="f1_macro_cv" name="F1 macro (k-fold CV)" stroke="#4FA8D8" strokeWidth={2} dot={{ r: 3 }} />
      </LineChart>
    </ResponsiveContainer>
  );
}

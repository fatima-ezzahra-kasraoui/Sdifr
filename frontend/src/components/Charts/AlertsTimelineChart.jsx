import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { SEVERITY_HEX } from "../Badges/SeverityBadge";

function bucketByHour(changes) {
  const buckets = {};
  (changes || []).forEach((c) => {
    if (!c.detected_at) return;
    const d = new Date(c.detected_at);
    const key = `${String(d.getHours()).padStart(2, "0")}:00`;
    buckets[key] = buckets[key] || { time: key, CRITIQUE: 0, ELEVEE: 0, MOYENNE: 0, FAIBLE: 0 };
    const sev = c.severity_predite;
    if (buckets[key][sev] !== undefined) buckets[key][sev] += 1;
  });
  return Object.values(buckets).sort((a, b) => (a.time > b.time ? 1 : -1));
}

export default function AlertsTimelineChart({ changes }) {
  const data = bucketByHour(changes);

  if (data.length === 0) {
    return <div className="flex h-[220px] items-center justify-center text-sm text-slate-600">Aucun événement à représenter</div>;
  }

  return (
    <ResponsiveContainer width="100%" height={220}>
      <BarChart data={data} barCategoryGap={18}>
        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
        <XAxis dataKey="time" tick={{ fill: "#64748B", fontSize: 11 }} axisLine={{ stroke: "rgba(255,255,255,0.08)" }} tickLine={false} />
        <YAxis allowDecimals={false} tick={{ fill: "#64748B", fontSize: 11 }} axisLine={false} tickLine={false} width={28} />
        <Tooltip
          contentStyle={{ background: "#0F131B", border: "1px solid rgba(255,255,255,0.08)", borderRadius: 10, fontSize: 12 }}
          cursor={{ fill: "rgba(255,255,255,0.03)" }}
        />
        <Bar dataKey="CRITIQUE" stackId="s" fill={SEVERITY_HEX.CRITIQUE} radius={[0, 0, 0, 0]} />
        <Bar dataKey="ELEVEE" stackId="s" fill={SEVERITY_HEX.ELEVEE} />
        <Bar dataKey="MOYENNE" stackId="s" fill={SEVERITY_HEX.MOYENNE} />
        <Bar dataKey="FAIBLE" stackId="s" fill={SEVERITY_HEX.FAIBLE} radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
}

import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from "recharts";
import { SEVERITY_HEX, SEVERITY_ORDER } from "../Badges/SeverityBadge";

export default function SeverityDistributionChart({ items, dataKey = "severity_predite" }) {
  const counts = SEVERITY_ORDER.reduce((acc, sev) => ({ ...acc, [sev]: 0 }), {});
  (items || []).forEach((item) => {
    const sev = item[dataKey];
    if (counts[sev] !== undefined) counts[sev] += 1;
  });

  const chartData = SEVERITY_ORDER
    .map((sev) => ({ name: sev, value: counts[sev] }))
    .filter((d) => d.value > 0);

  if (chartData.length === 0) {
    return <div className="flex h-[220px] items-center justify-center text-sm text-slate-600">Aucune donnée</div>;
  }

  return (
    <ResponsiveContainer width="100%" height={220}>
      <PieChart>
        <Pie
          data={chartData}
          dataKey="value"
          nameKey="name"
          innerRadius={55}
          outerRadius={85}
          paddingAngle={3}
          strokeWidth={0}
        >
          {chartData.map((entry) => (
            <Cell key={entry.name} fill={SEVERITY_HEX[entry.name]} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={{ background: "#0F131B", border: "1px solid rgba(255,255,255,0.08)", borderRadius: 10, fontSize: 12 }}
          itemStyle={{ color: "#E7ECF2" }}
        />
        <Legend
          verticalAlign="bottom"
          height={28}
          iconType="circle"
          iconSize={8}
          formatter={(value) => <span className="text-xs text-slate-400">{value}</span>}
        />
      </PieChart>
    </ResponsiveContainer>
  );
}

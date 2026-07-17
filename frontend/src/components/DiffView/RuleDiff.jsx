import clsx from "clsx";

function toDisplay(value) {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) return value.join(", ");
  return String(value);
}

const FIELD_LABELS = {
  from_zone: "Zone source", to_zone: "Zone destination", source: "Source",
  destination: "Destination", application: "Application", service: "Service",
  action: "Action", disabled: "Désactivée",
};

/**
 * Rendu avant/après façon "diff Git" :
 *  - RULE_ADDED   : bloc entièrement vert (nouvelle règle)
 *  - RULE_REMOVED : bloc entièrement rouge (règle disparue)
 *  - RULE_MODIFIED: une ligne rouge (avant) + une ligne verte (après)
 *    par champ modifié, le reste des champs en neutre.
 */
export default function RuleDiff({ change }) {
  const type = change.type;

  if (type === "RULE_ADDED") {
    const details = change.details || {};
    return (
      <div className="overflow-hidden rounded-lg border border-severity-faible/25 bg-severity-faibleBg/40 font-mono text-xs">
        {Object.entries(FIELD_LABELS).map(([key, label]) => (
          <DiffLine key={key} sign="+" label={label} value={toDisplay(details[key])} tone="add" />
        ))}
      </div>
    );
  }

  if (type === "RULE_REMOVED") {
    const details = change.details || {};
    return (
      <div className="overflow-hidden rounded-lg border border-severity-critique/25 bg-severity-critiqueBg/40 font-mono text-xs">
        {Object.entries(FIELD_LABELS).map(([key, label]) => (
          <DiffLine key={key} sign="−" label={label} value={toDisplay(details[key])} tone="remove" />
        ))}
      </div>
    );
  }

  // RULE_MODIFIED
  const changes = change.changes || {};
  const fields = Object.keys(changes);
  if (fields.length === 0) {
    return <p className="text-xs text-slate-600">Aucun détail de changement disponible.</p>;
  }

  return (
    <div className="overflow-hidden rounded-lg border border-white/10 font-mono text-xs">
      {fields.map((field) => (
        <div key={field} className="border-b border-white/[0.04] last:border-none">
          <DiffLine sign="−" label={FIELD_LABELS[field] || field} value={toDisplay(changes[field]?.avant)} tone="remove" />
          <DiffLine sign="+" label={FIELD_LABELS[field] || field} value={toDisplay(changes[field]?.apres)} tone="add" />
        </div>
      ))}
    </div>
  );
}

function DiffLine({ sign, label, value, tone }) {
  return (
    <div
      className={clsx(
        "flex items-start gap-3 px-3 py-1.5",
        tone === "add" && "bg-severity-faibleBg/60 text-severity-faible",
        tone === "remove" && "bg-severity-critiqueBg/60 text-severity-critique"
      )}
    >
      <span className="select-none font-bold">{sign}</span>
      <span className="min-w-[130px] shrink-0 text-slate-500">{label}</span>
      <span className="break-all">{value}</span>
    </div>
  );
}

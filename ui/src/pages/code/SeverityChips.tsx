import { Badge } from "../../components/ui";
import { severityTone } from "../../lib/cryptoEstate";

const ORDER = ["critical", "high", "medium", "low"] as const;

export function SeverityChips({ counts }: { counts?: Record<string, number> }) {
  const shown = ORDER.filter((s) => (counts?.[s] ?? 0) > 0);
  if (shown.length === 0)
    return <span className="text-muted-foreground">None</span>;
  return (
    <span className="inline-flex flex-wrap gap-1.5">
      {shown.map((s) => (
        <Badge key={s} tone={severityTone(s)}>
          {counts?.[s]} {s}
        </Badge>
      ))}
    </span>
  );
}

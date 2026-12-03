import { Badge } from "../../components/ui";
import { formatWhen, relativeTime } from "../../lib/cryptoEstate";
import type { CodeRepositoryInfo } from "./codeApi";

const MODE_LABEL: Record<string, string> = {
  upload: "Upload",
  scheduled: "Scheduled",
  both: "Upload and scheduled",
};

// An older hub sends no scan_mode; show nothing rather than guess.
export function ScanMode({ r }: { r: CodeRepositoryInfo }) {
  if (!r.scan_mode) return null;
  const upload = r.scan_mode !== "scheduled";
  const scheduled = r.scan_mode !== "upload";
  return (
    <div className="space-y-0.5">
      <Badge tone={r.scan_mode === "upload" ? "neutral" : "info"}>
        {MODE_LABEL[r.scan_mode] ?? r.scan_mode}
      </Badge>
      {upload ? (
        <div className="text-xs text-muted-foreground">
          Last upload{" "}
          <span title={formatWhen(r.last_upload)}>
            {r.last_upload ? relativeTime(r.last_upload) : "never"}
          </span>
        </div>
      ) : null}
      {scheduled ? (
        <div className="text-xs text-muted-foreground">
          Last scheduled{" "}
          <span title={formatWhen(r.last_scheduled)}>
            {r.last_scheduled ? relativeTime(r.last_scheduled) : "never"}
          </span>
        </div>
      ) : null}
    </div>
  );
}

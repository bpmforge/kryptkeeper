import { Copy } from "lucide-react";
import { toast } from "sonner";
import { Badge, StateMessage, Button } from "./ui";
import {
  custodyLabel,
  custodyTone,
  encryptionLabel,
  encryptionTone,
  errorState,
  middleTruncate,
  quantumLabel,
  quantumTone,
  severityLabel,
  severityTone,
} from "../lib/cryptoEstate";

export function PreviewBadge() {
  return <Badge tone="info">Preview</Badge>;
}

// Host encryption left preview in 1.7 except on macOS, which has only fixture proof.
export function MacOSPreviewNote() {
  return (
    <span className="text-xs text-muted-foreground" data-testid="macos-preview-note">
      macOS hosts: preview (not yet run on a real Mac)
    </span>
  );
}

export function ExperimentalBadge() {
  return <Badge tone="warning">Experimental</Badge>;
}

export function CustodyBadge({ value }: { value?: string }) {
  return <Badge tone={custodyTone(value)}>{custodyLabel(value)}</Badge>;
}

export function EncryptionBadge({ value }: { value?: string }) {
  return <Badge tone={encryptionTone(value)}>{encryptionLabel(value)}</Badge>;
}

export function QuantumBadge({ value }: { value?: string }) {
  return <Badge tone={quantumTone(value)}>{quantumLabel(value)}</Badge>;
}

export function SeverityBadge({ value }: { value?: string }) {
  return <Badge tone={severityTone(value)}>{severityLabel(value)}</Badge>;
}

export function FindingsCell({
  count,
  severity,
}: {
  count?: number;
  severity?: string;
}) {
  if (!count) return <span className="text-muted-foreground">None</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span>{count}</span>
      <SeverityBadge value={severity} />
    </span>
  );
}

// Identifiers only; the inventory never holds key material.
export function NativeId({ value }: { value?: string }) {
  if (!value) return <span>—</span>;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success("Identifier copied");
    } catch {
      toast.error("Could not copy to clipboard");
    }
  };
  return (
    <span className="inline-flex items-center gap-1 font-mono text-xs">
      <span title={value}>{middleTruncate(value)}</span>
      <button
        type="button"
        onClick={copy}
        aria-label={`Copy identifier ${value}`}
        className="rounded p-1 text-muted-foreground hover:text-foreground focus:outline-none focus:ring-2 focus:ring-ring/60"
      >
        <Copy size={12} aria-hidden="true" />
      </button>
    </span>
  );
}

export function CryptoError({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry?: () => void;
}) {
  const { title, message } = errorState(error);
  return (
    <StateMessage
      tone="error"
      title={title}
      message={message}
      action={onRetry ? <Button onClick={onRetry}>Retry</Button> : undefined}
    />
  );
}

// The dashboard gauge's word. The score is an average over every
// certificate, so it can sit low while a critical finding exists; the word
// follows the worst finding so the two never disagree.
export function gaugeRiskLevel(
  score: number,
  critical: number,
  high: number,
): "high" | "elevated" | "low" {
  if (critical > 0 || score > 60) return "high";
  if (high > 0 || score > 30) return "elevated";
  return "low";
}

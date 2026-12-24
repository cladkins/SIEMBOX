/** What the "Generate with AI" dialogs need of a parser or rule generation answer. */
export interface AiGenerationResult {
  ok: boolean;
  parser?: unknown;
  rule?: unknown;
  /** The last model call itself failed: its error is the whole story unless an earlier attempt left a draft. */
  provider_failed?: boolean;
}

/**
 * Show the validation verdict ("Valid ..." / "Not fully valid after N
 * attempt(s)") for this answer. Not when the provider call failed before any
 * attempt produced something to validate: only the provider's error applies.
 */
export function showsValidation(result: AiGenerationResult | null | undefined): boolean {
  if (!result) return false;
  return !result.provider_failed || !!(result.parser || result.rule);
}

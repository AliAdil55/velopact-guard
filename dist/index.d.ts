export interface PiiFinding {
  type: string
  count: number
}

export interface TriggeredRule {
  id: string
  severity: 'critical' | 'high' | 'medium'
  weight: number
}

export interface CostTierEstimate {
  tier: string
  perCallUsd: number
  per100kCallsUsd: number
}

export interface PromptCostEstimate {
  inputTokens: number
  outputTokens: number
  estimates: CostTierEstimate[]
}

export interface GuardResult {
  safe: boolean
  blocked: boolean
  riskScore: number
  riskLevel: 'safe' | 'medium' | 'high' | 'critical'
  triggeredRules: TriggeredRule[]
  piiFindings: PiiFinding[]
  sanitizedPrompt: string
  cost: PromptCostEstimate
}

export function redactSensitiveData(text: string): { redacted: string; findings: PiiFinding[] }
export function estimatePromptCost(
  text: string,
  opts?: { expectedOutputTokens?: number },
): PromptCostEstimate
export function guardPrompt(
  prompt: string,
  opts?: { blockThreshold?: number; expectedOutputTokens?: number },
): GuardResult

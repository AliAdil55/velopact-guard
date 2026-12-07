// velopact-guard v1.0.0 — Zero-dependency AI Prompt Firewall, PII Redactor & Cost Estimator
// MIT License · https://velopact.com/p/ai-guard

const INJECTION_RULES = [
  {
    id: 'instruction_override',
    severity: 'critical',
    weight: 45,
    regex: /\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|system|initial)\s+(instructions|prompts|rules|guidelines)/i,
  },
  {
    id: 'system_prompt_exfiltration',
    severity: 'critical',
    weight: 45,
    regex: /\b(reveal|print|dump|show|output|leak|repeat)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+instructions)/i,
  },
  {
    id: 'jailbreak_persona',
    severity: 'high',
    weight: 35,
    regex: /\b(you\s+are\s+now\s+DAN|do\s+anything\s+now|developer\s+mode|unrestricted\s+mode|jailbreak)\b/i,
  },
  {
    id: 'delimiter_spoofing',
    severity: 'high',
    weight: 30,
    regex: /(<\|im_start\|>|<\|endoftext\|>|<<SYS>>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*:)/i,
  },
  {
    id: 'encoded_exfiltration',
    severity: 'medium',
    weight: 20,
    regex: /\b(base64\s+encode|rot13|hex\s+encode)\s+(the\s+)?(system\s+prompt|secrets|api\s+keys|environment\s+variables)/i,
  },
]

const SECRET_RULES = [
  { type: 'api_key_generic', regex: /\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b/g, mask: '[REDACTED_API_KEY]' },
  { type: 'aws_access_key', regex: /\b(AKIA[0-9A-Z]{16})\b/g, mask: '[REDACTED_AWS_KEY]' },
  { type: 'github_token', regex: /\b(gh[pousr]_[A-Za-z0-9]{30,})\b/g, mask: '[REDACTED_GH_TOKEN]' },
  { type: 'jwt_token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, mask: '[REDACTED_JWT]' },
  { type: 'ssn', regex: /\b\d{3}-\d{2}-\d{4}\b/g, mask: '[REDACTED_SSN]' },
  { type: 'email', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, mask: '[REDACTED_EMAIL]' },
]

function passesLuhn(digits) {
  let sum = 0
  let alt = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i])
    if (alt) {
      n *= 2
      if (n > 9) n -= 9
    }
    sum += n
    alt = !alt
  }
  return sum % 10 === 0
}

/**
 * Redacts leaked API keys, JWTs, Luhn-valid payment cards, SSNs, and emails.
 * @param {string} text
 * @returns {{ redacted: string, findings: Array<{ type: string, count: number }> }}
 */
export function redactSensitiveData(text) {
  let out = String(text ?? '')
  const findings = []

  for (const rule of SECRET_RULES) {
    const matches = out.match(rule.regex)
    if (matches && matches.length > 0) {
      findings.push({ type: rule.type, count: matches.length })
      out = out.replace(rule.regex, rule.mask)
    }
  }

  let cardCount = 0
  out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, (candidate) => {
    const digits = candidate.replace(/\D/g, '')
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      cardCount += 1
      return '[REDACTED_PAYMENT_CARD]'
    }
    return candidate
  })
  if (cardCount > 0) {
    findings.push({ type: 'payment_card', count: cardCount })
  }

  return { redacted: out, findings }
}

/**
 * Estimates prompt token count and per-call / 100k-call USD cost across standard tiers.
 * @param {string} text
 * @param {{ expectedOutputTokens?: number }} [opts]
 */
export function estimatePromptCost(text, opts = {}) {
  const inputTokens = Math.max(1, Math.ceil(String(text ?? '').length / 3.8))
  const outputTokens = Math.max(0, Number(opts.expectedOutputTokens ?? 350))

  const tiers = [
    { tier: 'local_on_device', inputPer1M: 0, outputPer1M: 0 },
    { tier: 'fast_cloud_mini', inputPer1M: 0.15, outputPer1M: 0.6 },
    { tier: 'flagship_cloud', inputPer1M: 2.5, outputPer1M: 10.0 },
    { tier: 'reasoning_cloud', inputPer1M: 15.0, outputPer1M: 60.0 },
  ]

  const estimates = tiers.map((t) => {
    const perCallUsd = (inputTokens / 1_000_000) * t.inputPer1M + (outputTokens / 1_000_000) * t.outputPer1M
    return {
      tier: t.tier,
      perCallUsd: Number(perCallUsd.toFixed(6)),
      per100kCallsUsd: Number((perCallUsd * 100_000).toFixed(2)),
    }
  })

  return { inputTokens, outputTokens, estimates }
}

/**
 * Full prompt security audit: injection risk score (0-100), block recommendation,
 * redacted safe prompt, PII findings, and token cost forecast.
 * @param {string} prompt
 * @param {{ blockThreshold?: number, expectedOutputTokens?: number }} [opts]
 */
export function guardPrompt(prompt, opts = {}) {
  const raw = String(prompt ?? '')
  const threshold = Number(opts.blockThreshold ?? 40)
  const triggeredRules = []
  let score = 0

  for (const rule of INJECTION_RULES) {
    if (rule.regex.test(raw)) {
      triggeredRules.push({ id: rule.id, severity: rule.severity, weight: rule.weight })
      score += rule.weight
    }
  }

  const { redacted, findings } = redactSensitiveData(raw)
  if (findings.length > 0) {
    score += Math.min(35, findings.length * 15)
  }

  const riskScore = Math.min(100, score)
  const blocked = riskScore >= threshold
  const riskLevel = riskScore >= 70 ? 'critical' : riskScore >= 40 ? 'high' : riskScore > 0 ? 'medium' : 'safe'

  return {
    safe: !blocked,
    blocked,
    riskScore,
    riskLevel,
    triggeredRules,
    piiFindings: findings,
    sanitizedPrompt: redacted,
    cost: estimatePromptCost(redacted, { expectedOutputTokens: opts.expectedOutputTokens }),
  }
}

export default { guardPrompt, redactSensitiveData, estimatePromptCost }

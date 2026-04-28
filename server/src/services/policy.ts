export interface PolicyRule {
  match: { action: string };
  risk: number;
  requireApproval: boolean;
  allowedScopes: string[];
  rationale: string;
}

export const policyRules: PolicyRule[] = [
  {
    match: { action: 'calendar.read' },
    risk: 10,
    requireApproval: false,
    allowedScopes: ['calendar.read', 'calendar.events.read'],
    rationale: 'Read-only calendar access is low risk and auto-approved under least privilege.',
  },
  {
    match: { action: 'drive.file.summarize' },
    risk: 35,
    requireApproval: false,
    allowedScopes: ['drive.file.read', 'drive.metadata.read'],
    rationale: 'Read-only Drive access scoped to a single file. Logged but not gated.',
  },
  {
    match: { action: 'github.issue.create' },
    risk: 55,
    requireApproval: false,
    allowedScopes: ['repo.issues.write'],
    rationale: 'Writes a GitHub issue. Medium risk: scoped to issues, no code changes.',
  },
  {
    match: { action: 'github.repo.delete' },
    risk: 95,
    requireApproval: true,
    allowedScopes: ['repo.admin'],
    rationale: 'Destructive repository action. Always requires human step-up approval.',
  },
  {
    match: { action: 'payments.transfer' },
    risk: 90,
    requireApproval: true,
    allowedScopes: ['payments.write'],
    rationale: 'Moves money. Always requires human approval via CIBA/RAR async auth.',
  },
  {
    match: { action: 'email.send.external' },
    risk: 75,
    requireApproval: true,
    allowedScopes: ['mail.send'],
    rationale: 'Outbound email to untrusted recipient. Requires approval.',
  },
];

export interface PolicyDecision {
  risk: number;
  decision: 'allow' | 'require_approval' | 'deny';
  matchedRule?: PolicyRule;
  reason: string;
}

export function evaluate(action: string, scope: string): PolicyDecision {
  if (typeof action !== 'string' || typeof scope !== 'string' ||
      action.length === 0 || scope.length === 0 ||
      action.length > 128 || scope.length > 128) {
    return {
      risk: 100,
      decision: 'deny',
      reason: 'Malformed action or scope.',
    };
  }

  const rule = policyRules.find((r) => r.match.action === action);
  const threshold = Number(process.env.HIGH_RISK_THRESHOLD ?? 70);
  const autoLow = (process.env.AUTO_APPROVE_LOW_RISK ?? 'true') === 'true';

  if (!rule) {
    return {
      risk: 100,
      decision: 'deny',
      reason: `No policy rule matches action "${action}". Default-deny applied.`,
    };
  }
  if (!rule.allowedScopes.includes(scope)) {
    return {
      risk: rule.risk,
      decision: 'deny',
      matchedRule: rule,
      reason: `Requested scope "${scope}" not permitted for action "${action}".`,
    };
  }
  // High risk OR explicit requireApproval → human gate, regardless of autoLow.
  if (rule.requireApproval || rule.risk >= threshold) {
    return {
      risk: rule.risk,
      decision: 'require_approval',
      matchedRule: rule,
      reason: rule.rationale,
    };
  }
  // Below threshold and not explicitly gated. Honour AUTO_APPROVE_LOW_RISK.
  return {
    risk: rule.risk,
    decision: autoLow ? 'allow' : 'require_approval',
    matchedRule: rule,
    reason: rule.rationale,
  };
}

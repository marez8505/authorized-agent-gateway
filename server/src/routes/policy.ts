import { Router } from 'express';
import { policyRules } from '../services/policy.js';

export const policyRouter = Router();

policyRouter.get('/', (_req, res) => {
  res.json({
    highRiskThreshold: Number(process.env.HIGH_RISK_THRESHOLD ?? 70),
    autoApproveLowRisk: (process.env.AUTO_APPROVE_LOW_RISK ?? 'true') === 'true',
    rules: policyRules,
  });
});

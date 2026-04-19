import { Router } from 'express';
import { actionsRouter } from './actions.js';
import { approvalsRouter } from './approvals.js';
import { auditRouter } from './audit.js';
import { connectorsRouter } from './connectors.js';
import { policyRouter } from './policy.js';
import { dashboardRouter } from './dashboard.js';

export const router = Router();

router.use('/actions', actionsRouter);
router.use('/approvals', approvalsRouter);
router.use('/audit', auditRouter);
router.use('/connectors', connectorsRouter);
router.use('/policy', policyRouter);
router.use('/dashboard', dashboardRouter);

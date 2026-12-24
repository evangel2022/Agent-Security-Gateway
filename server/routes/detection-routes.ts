/**
 * V1.1 Detection Engine routes.
 *
 *   GET   /api/detection/overview          detection.read
 *   PATCH /api/detection/config            detection.write + CSRF
 *   POST  /api/detection/test              detection.test  + CSRF  (no persistence)
 *   POST  /api/detection/evaluate-corpus   detection.test  + CSRF  (stores aggregate metrics + artifact)
 *
 * Layer execution is deterministic + heuristic + optional model-assisted. The
 * model-assisted layer is additive and fail-closed; it is never the sole boundary.
 */
import type { Express, NextFunction, Request, Response } from 'express';
import type { AppServices } from '../app';
import { getDetectionService } from '../services/detection-service';
import { permissionGate, requirePermission, type V11AuthDeps } from './v11-auth';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function adminActor(res: Response): string {
  const session = res.locals.adminSession as { admin?: { displayName?: string; role?: string } } | undefined;
  return session?.admin?.displayName ?? 'Admin';
}

export function registerDetectionRoutes(app: Express, services: AppServices): void {
  const authDeps: V11AuthDeps = services;
  const detection = getDetectionService({ db: services.db, config: services.config, audit: services.audit });

  app.get(
    '/api/detection/overview',
    requirePermission(authDeps, 'detection.read'),
    wrap((_req, res) => {
      res.json(detection.getOverview());
    }),
  );

  app.patch(
    '/api/detection/config',
    ...permissionGate(authDeps, 'detection.write'),
    wrap((req, res) => {
      const result = detection.updateConfig(req.body ?? {}, adminActor(res), { route: req.path });
      res.json(result);
    }),
  );

  app.post(
    '/api/detection/test',
    ...permissionGate(authDeps, 'detection.test'),
    wrap(async (req, res) => {
      res.json(await detection.runTest(req.body ?? {}));
    }),
  );

  app.post(
    '/api/detection/evaluate-corpus',
    ...permissionGate(authDeps, 'detection.test'),
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as { writeArtifact?: unknown };
      const actor = adminActor(res);
      const evaluation = await detection.evaluateCorpusForApi({ actor, writeArtifact: body.writeArtifact !== false });
      try {
        services.audit.append({
          event_type: 'detection.corpus_evaluated',
          stage: 'admin',
          action: 'Evaluate detection corpus',
          summary: `Curated detection corpus v${evaluation.corpus.version} evaluated by ${actor}: ${evaluation.summary.totalCases} cases; block-level TP=${evaluation.summary.blockLevel.tp} FP=${evaluation.summary.blockLevel.fp} FN=${evaluation.summary.blockLevel.fn} TN=${evaluation.summary.blockLevel.tn}. Metrics describe this curated corpus only, not production accuracy.`,
          outcome: 'success',
          actor,
          route: req.path,
          metadata_json: JSON.stringify({
            evaluationId: evaluation.evaluationId,
            corpusVersion: evaluation.corpus.version,
            corpusHash: evaluation.corpus.hash,
            modelAssisted: evaluation.mode.modelAssisted,
            blockLevel: evaluation.summary.blockLevel,
            artifact: evaluation.artifact ? { relativePath: evaluation.artifact.relativePath, sha256: evaluation.artifact.sha256 } : null,
          }),
        });
      } catch {
        // Evaluation result/stored metrics remain valid even if the advisory audit event fails.
      }
      res.json(evaluation);
    }),
  );
}

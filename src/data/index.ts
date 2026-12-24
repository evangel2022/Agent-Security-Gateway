/* -------------------------------------------------------------------------- */
/*  Data entry point used by the console pages.                                */
/*                                                                             */
/*  V1.0 RC: every export below is a live binding fed by GET /api/bootstrap    */
/*  (see ./live.ts). The P0 static seed modules remain in this folder only     */
/*  for unit-level reference and are NOT imported by page code.                */
/* -------------------------------------------------------------------------- */

export * from './live';

export {
  DEMO_NOW,
  DEMO_NOW_ISO,
  DEMO_DATE_LABEL,
  formatConfidence,
  formatCompact,
  formatDate,
  formatDateLong,
  formatDateTime,
  formatDuration,
  formatFullDateTime,
  formatLatency,
  formatNumber,
  formatPercent,
  formatRelative,
  formatRelativeShort,
  formatTime,
  formatTimeSeconds,
} from '../lib/format';

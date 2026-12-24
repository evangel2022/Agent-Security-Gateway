import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { EnforcementResult } from '../../types';

/** Plain-language explanation of what the live enforcement outcome means. */
export const ENFORCEMENT_NOTES: Record<EnforcementResult, string> = {
  blocked: 'The gateway terminated this request before model or tool execution. No response was returned to the agent.',
  redacted: 'Sensitive spans were masked before the payload continued through the request path.',
  pending_approval: 'The request is paused and bound to an approval record. No tool or model execution has occurred.',
  allowed: 'The request was forwarded under the matched allow policy. No restriction was applied.',
  logged: 'No blocking rule matched. The request was allowed and retained for monitoring and review.',
  approved_executed: 'A bound human approval was consumed and the tool execution completed. The approval is single-use and cannot be replayed.',
  approval_revalidation_failed: 'Execution was rejected before any side effect because the approval binding failed revalidation (replay, tampering, expiry or stale context).',
};

export interface FocusParamApi {
  focus: string | null;
  openFocus: (id: string) => void;
  replaceFocus: (id: string) => void;
  closeFocus: () => void;
}

/** Deep-linkable `?focus=<id>` drawer state. Opening pushes history; closing replaces it. */
export function useFocusParam(): FocusParamApi {
  const [searchParams, setSearchParams] = useSearchParams();

  const update = useCallback(
    (id: string | null, replace: boolean) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (id) next.set('focus', id);
          else next.delete('focus');
          return next;
        },
        { replace },
      );
    },
    [setSearchParams],
  );

  return {
    focus: searchParams.get('focus'),
    openFocus: (id: string) => update(id, false),
    replaceFocus: (id: string) => update(id, true),
    closeFocus: () => update(null, true),
  };
}


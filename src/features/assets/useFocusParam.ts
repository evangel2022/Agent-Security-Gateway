import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';

export interface FocusParamApi {
  /** Raw `?focus=` value from the URL, if any. */
  focus: string | null;
  /** Open a record drawer, keeping every other query parameter (e.g. `tab`). */
  openFocus: (id: string) => void;
  /** Close the drawer by removing `focus`, keeping every other query parameter. */
  closeFocus: () => void;
}

/**
 * Deep-link convention for the asset & fleet pages: `?focus=<record-id>` opens the
 * matching detail drawer and closing it clears the parameter again.
 */
export function useFocusParam(): FocusParamApi {
  const [searchParams, setSearchParams] = useSearchParams();
  const focus = searchParams.get('focus');

  const openFocus = useCallback(
    (id: string) => {
      setSearchParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set('focus', id);
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const closeFocus = useCallback(() => {
    setSearchParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete('focus');
        return next;
      },
      { replace: true },
    );
  }, [setSearchParams]);

  return { focus, openFocus, closeFocus };
}

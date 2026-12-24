import { useEffect } from 'react';

/**
 * Confirmation modals are rendered on top of an open detail drawer. Both shared
 * overlays listen for Escape at the document level, so without a guard one
 * Escape press would close the modal *and* the drawer beneath it. This capture
 * listener runs first and closes only the modal.
 */
export function useOverlayEscape(open: boolean, onClose: () => void): void {
  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      event.stopImmediatePropagation();
      onClose();
    }
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [open, onClose]);
}

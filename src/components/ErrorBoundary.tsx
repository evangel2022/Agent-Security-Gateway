import { Component, type ErrorInfo, type ReactNode } from 'react';
import { ErrorState } from './ui/ErrorState';
import { Button } from './ui/Button';

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Console view error:', error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="page">
          <div className="panel" style={{ marginTop: 24 }}>
            <ErrorState
              title="This console view hit an unexpected error"
              description="The console caught the error before it could break the rest of the view. No gateway records were modified. Reload the view, or return to the Command Center if the error persists."
              onRetry={() => this.setState({ hasError: false })}
              retryLabel="Reload this view"
              action={
                <Button variant="primary" size="sm" onClick={() => window.location.assign('/')}>
                  Back to Command Center
                </Button>
              }
            />
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

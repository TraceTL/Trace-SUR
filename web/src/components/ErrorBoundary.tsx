import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ resetKey: string; children: React.ReactNode }, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: any): State {
    return { hasError: true, message: error?.message || '组件渲染异常' };
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.hasError) {
      this.setState({ hasError: false, message: '' });
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="g-card p-10 text-center max-w-lg mx-auto my-10 space-y-3">
          <AlertTriangle className="w-8 h-8 text-gyellow mx-auto" />
          <h3 className="text-base font-semibold text-gtext">视图加载时遇到临时异常</h3>
          <p className="text-xs text-gmuted break-all">{this.state.message}</p>
          <button
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="g-btn-primary !text-xs mx-auto"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            重新加载当前视图
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

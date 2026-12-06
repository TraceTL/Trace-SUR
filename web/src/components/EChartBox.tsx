import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';

interface EChartBoxProps {
  option: echarts.EChartsOption;
  height?: number | string;
  className?: string;
}

export const EChartBox: React.FC<EChartBoxProps> = ({ option, height = 290, className = '' }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let disposed = false;
    let rafId = 0;
    let instance: echarts.ECharts | null = null;

    try {
      instance = echarts.init(el);
      chartRef.current = instance;
      if (option) {
        instance.setOption(option, { notMerge: true });
      }
    } catch {
      // ignore init errors on hidden/unmounted container
    }

    const ro = new ResizeObserver(() => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        if (disposed || !instance || instance.isDisposed()) return;
        if (el.clientWidth > 0 && el.clientHeight > 0) {
          try {
                            instance.resize();
          } catch {
            // ignore transient resize error
          }
        }
      });
    });
    ro.observe(el);

    return () => {
      disposed = true;
      cancelAnimationFrame(rafId);
      ro.disconnect();
      chartRef.current = null;
      if (instance && !instance.isDisposed()) {
        try {
          instance.clear();
          instance.dispose();
        } catch {
          // ignore cleanup exception during rapid navigation
        }
      }
    };
  }, []);

  useEffect(() => {
    const inst = chartRef.current;
    if (inst && !inst.isDisposed() && option) {
      try {
        inst.setOption(option, { notMerge: true });
      } catch {
        // ignore option race
      }
    }
  }, [option]);

  return <div ref={containerRef} style={{ height }} className={`w-full ${className}`} />;
};

import React, { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

export const MATERIAL_EASE: [number, number, number, number] = [0.2, 0, 0, 1];

// Smoothly interpolates integer or formatted numeric transitions without jarring jumps
export const AnimatedNumber: React.FC<{
  value: number;
  formatter?: (n: number) => string;
  durationMs?: number;
}> = ({ value, formatter, durationMs = 520 }) => {
  const [display, setDisplay] = useState<number>(value);
  const prevRef = useRef<number>(value);

  useEffect(() => {
    const startVal = prevRef.current;
    const endVal = value || 0;
    if (startVal === endVal) return;

    const startTime = performance.now();
    let rafId = 0;

    const step = (now: number) => {
      const elapsed = now - startTime;
      const t = Math.min(1, elapsed / durationMs);
      // Cubic ease-out
      const eased = 1 - Math.pow(1 - t, 3);
      const current = startVal + (endVal - startVal) * eased;
      setDisplay(current);
      if (t < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        prevRef.current = endVal;
        setDisplay(endVal);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [value, durationMs]);

  if (formatter) {
    return <>{formatter(Math.round(display))}</>;
  }
  return <>{Math.round(display).toLocaleString('zh-CN')}</>;
};

// Material 3 segmented pill bar with shared-layout sliding highlight
export function SlidingTabs<T extends string>({
  layoutId,
  options,
  value,
  onChange,
  size = 'sm',
}: {
  layoutId: string;
  options: { key: T; label: React.ReactNode }[];
  value: T;
  onChange: (k: T) => void;
  size?: 'xs' | 'sm';
}) {
  const padClass = size === 'xs' ? 'px-3 py-1 text-xs' : 'px-3.5 py-1.5 text-xs';
  return (
    <div className="inline-flex items-center bg-gsurface p-1 rounded-full border border-gdivider relative">
      {options.map((opt) => {
        const active = value === opt.key;
        return (
          <button
            type="button"
            key={opt.key}
            onClick={() => onChange(opt.key)}
            className={`relative z-10 rounded-full font-medium transition-colors whitespace-nowrap inline-flex items-center gap-1.5 ${padClass} ${
              active ? 'text-gblue font-semibold' : 'text-gmuted hover:text-gtext'
            }`}
          >
            {active && (
              <motion.span
                layoutId={layoutId}
                transition={{ type: 'spring', stiffness: 460, damping: 34 }}
                className="absolute inset-0 rounded-full bg-white shadow-[0_1px_2px_rgba(60,64,67,0.14)] border border-gblue/15 -z-10"
              />
            )}
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

// Non-blocking page transition: mounts new page immediately with smooth fade+lift
// (avoids Framer Motion AnimatePresence mode="wait" exit deadlock with nested layoutId tabs & ECharts!)
export const PageMotion: React.FC<{ pageKey: string; children: React.ReactNode }> = ({
  pageKey,
  children,
}) => (
  <motion.div
    key={pageKey}
    initial={{ opacity: 0, y: 8 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.2, ease: MATERIAL_EASE }}
  >
    {children}
  </motion.div>
);

// Staggered card wrapper
export const MotionCard: React.FC<{
  index?: number;
  className?: string;
  children: React.ReactNode;
}> = ({ index = 0, className = '', children }) => (
  <motion.div
    initial={{ opacity: 0, y: 12 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.26, delay: Math.min(index * 0.04, 0.24), ease: MATERIAL_EASE }}
    className={`g-card ${className}`}
  >
    {children}
  </motion.div>
);

// Modal backdrop + spring dialog wrapper
export const MotionModal: React.FC<{
  open: boolean;
  onClose: () => void;
  maxWidthClass?: string;
  children: React.ReactNode;
}> = ({ open, onClose, maxWidthClass = 'max-w-md', children }) => (
  <AnimatePresence>
    {open && (
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.16 }}
        className="fixed inset-0 z-50 bg-black/35 backdrop-blur-[2px] flex items-center justify-center p-4"
        onClick={onClose}
      >
        <motion.div
          initial={{ opacity: 0, scale: 0.94, y: 10 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.96, y: 8 }}
          transition={{ type: 'spring', stiffness: 440, damping: 32 }}
          className={`bg-white rounded-2xl border border-gborder w-full ${maxWidthClass} shadow-xl overflow-hidden`}
          onClick={(e) => e.stopPropagation()}
        >
          {children}
        </motion.div>
      </motion.div>
    )}
  </AnimatePresence>
);

import React from 'react';
import { motion } from 'framer-motion';

export const TLLogo: React.FC<{ compact?: boolean }> = ({ compact }) => {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <motion.div
        whileHover={{ scale: 1.05, rotate: -2 }}
        transition={{ type: 'spring', stiffness: 400, damping: 20 }}
        className="w-8 h-8 rounded-lg bg-white border border-gdivider flex items-end justify-center gap-[3px] p-1.5 shadow-[0_1px_2px_rgba(60,64,67,0.08)]"
      >
        <span className="w-[3.5px] h-2.5 rounded-full bg-[#4285F4]" />
        <span className="w-[3.5px] h-3.5 rounded-full bg-[#EA4335]" />
        <span className="w-[3.5px] h-4 rounded-full bg-[#FBBC05]" />
        <span className="w-[3.5px] h-5 rounded-full bg-[#34A853]" />
      </motion.div>
      {!compact && (
        <div className="flex items-baseline gap-1.5">
          <span className="text-[19px] font-bold tracking-tight text-gtext">Trace</span>
          <span className="text-[13px] font-normal text-gmuted">网站监控与安全</span>
        </div>
      )}
    </div>
  );
};

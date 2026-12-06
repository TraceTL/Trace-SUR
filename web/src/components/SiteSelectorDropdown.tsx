import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Globe, ChevronDown, Check, Search, Layers, PlusCircle } from 'lucide-react';
import { formatNumber } from '../api';

export const SiteSelectorDropdown: React.FC<{
  sites: any[];
  value: string;
  onChange: (siteId: string) => void;
  onManageSites: () => void;
}> = ({ sites, value, onChange, onManageSites }) => {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const boxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onClickOutside);
    return () => document.removeEventListener('mousedown', onClickOutside);
  }, []);

  const currentSite = useMemo(() => sites.find((s) => s.id === value), [sites, value]);

  const filtered = useMemo(() => {
    const kw = query.trim().toLowerCase();
    if (!kw) return sites;
    return sites.filter((s) => (s.name || '').toLowerCase().includes(kw));
  }, [sites, query]);

  return (
    <div ref={boxRef} className="relative select-none">
      <motion.button
        whileTap={{ scale: 0.98 }}
        type="button"
        onClick={() => setOpen((o) => !o)}
        className={`inline-flex items-center gap-2 pl-3 pr-2.5 py-1.5 rounded-full border text-xs font-medium transition max-w-[260px] ${
          open
            ? 'bg-gblue-tint/50 border-gblue text-gblue shadow-sm'
            : 'bg-gsurface hover:bg-gray-200/60 border-gborder text-gtext'
        }`}
      >
        {value === 'all' ? (
          <Layers className="w-3.5 h-3.5 text-gblue shrink-0" />
        ) : (
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              currentSite?.enabled !== false ? 'bg-ggreen' : 'bg-gray-400'
            }`}
          />
        )}
        <span className="truncate font-medium">
          {value === 'all' ? `全部网站汇总 (${sites.length})` : currentSite?.name || '已选网站'}
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 text-gmuted shrink-0 transition-transform duration-200 ${
            open ? 'rotate-180 text-gblue' : ''
          }`}
        />
      </motion.button>

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: 6, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 4, scale: 0.98 }}
            transition={{ type: 'spring', stiffness: 460, damping: 32 }}
            className="absolute left-0 mt-2 w-80 bg-white border border-gborder rounded-2xl shadow-[0_8px_28px_rgba(60,64,67,0.16)] z-50 overflow-hidden"
          >
            {/* Search Box */}
            <div className="p-2.5 border-b border-gdivider bg-gsurface/50">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-gmuted absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索监控域名..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs bg-white border border-gdivider rounded-xl focus:outline-none focus:border-gblue"
                  autoFocus
                />
              </div>
            </div>

            <div className="max-h-72 overflow-y-auto p-1.5 space-y-0.5">
              {/* Global Summary Item */}
              <button
                type="button"
                onClick={() => {
                  onChange('all');
                  setOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs transition ${
                  value === 'all' ? 'bg-gblue-tint text-gblue font-semibold' : 'hover:bg-gsurface text-gtext'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <Globe className="w-4 h-4 text-gblue" />
                  <div className="text-left">
                    <div>全部网站汇总视图</div>
                    <div className="text-[10px] text-gmuted font-normal">聚合当前全部 {sites.length} 个托管站点</div>
                  </div>
                </div>
                {value === 'all' && <Check className="w-4 h-4 text-gblue shrink-0" />}
              </button>

              {filtered.length > 0 && <div className="my-1 border-t border-gdivider" />}

              {filtered.map((s) => {
                const selected = value === s.id;
                return (
                  <button
                    type="button"
                    key={s.id}
                    onClick={() => {
                      onChange(s.id);
                      setOpen(false);
                    }}
                    className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs transition ${
                      selected ? 'bg-gblue-tint text-gblue font-semibold' : 'hover:bg-gsurface text-gtext'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          s.enabled ? 'bg-ggreen' : 'bg-gray-300'
                        }`}
                      />
                      <div className="text-left min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-mono">{s.name}</span>
                          {s.ssl && (
                            <span className="px-1 py-0.2 rounded bg-ggreen-tint text-ggreen text-[9px] font-semibold shrink-0">
                              SSL
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-gmuted font-normal tabular-nums">
                          今日请求 {formatNumber(s.requests || 0)} · PV {formatNumber(s.pv || 0)}
                        </div>
                      </div>
                    </div>
                    {selected && <Check className="w-4 h-4 text-gblue shrink-0 ml-2" />}
                  </button>
                );
              })}

              {sites.length > 0 && filtered.length === 0 && (
                <div className="py-6 text-center text-xs text-gmuted">无匹配的网站域名</div>
              )}
            </div>

            <div className="p-2 border-t border-gdivider bg-gsurface/50">
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onManageSites();
                }}
                className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded-xl text-xs font-medium text-gblue hover:bg-gblue-tint/60 transition"
              >
                <PlusCircle className="w-3.5 h-3.5" />
                <span>管理或扫描新增监控网站</span>
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};

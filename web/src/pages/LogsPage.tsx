import React, { useEffect, useState } from 'react';
import {
  Search,
  Download,
  RotateCcw,
  FileText,
  ChevronLeft,
  ChevronRight,
  ShieldBan,
  Eye,
} from 'lucide-react';
import {
  apiFetch,
  buildTimeQuery,
  formatBytes,
  formatNumber,
  formatUnixTime,
  statusColorClass,
  TimeRangeState,
} from '../api';
import { LogDetailDrawer } from '../components/Modals';

export interface LogPresetFilter {
  ip?: string;
  uri?: string;
  spider?: string;
  status?: string;
  referer?: string;
}

export const LogsPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  presetFilter?: LogPresetFilter | null;
  onClearPreset?: () => void;
  onBlockIP: (ip: string) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, presetFilter, onClearPreset, onBlockIP, notify }) => {
  const [ip, setIp] = useState(presetFilter?.ip || '');
  const [method, setMethod] = useState('ALL');
  const [status, setStatus] = useState(presetFilter?.status || '');
  const [uri, setUri] = useState(presetFilter?.uri || '');
  const [domain, setDomain] = useState('');
  const [spider, setSpider] = useState(presetFilter?.spider || 'all');
  const [ua, setUa] = useState('');
  const [referer, setReferer] = useState(presetFilter?.referer || '');
  const [minLatency, setMinLatency] = useState('');
  const [onlyPost, setOnlyPost] = useState(false);
  const [location, setLocation] = useState('');
  const [showLocal, setShowLocal] = useState(false);
  const [resetTick, setResetTick] = useState(0);

  const [page, setPage] = useState(1);
  const [pageSize] = useState(50);
  const [items, setItems] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [selectedEntry, setSelectedEntry] = useState<any | null>(null);

  useEffect(() => {
    if (presetFilter) {
      setIp(presetFilter.ip || '');
      setUri(presetFilter.uri || '');
      setSpider(presetFilter.spider || 'all');
      setStatus(presetFilter.status || '');
      setReferer(presetFilter.referer || '');
      setPage(1);
      onClearPreset?.();
    }
  }, [presetFilter]);

  const buildQueryParams = (targetPage: number) => {
    const params = new URLSearchParams(buildTimeQuery(timeRange));
    params.set('site_id', siteId);
    params.set('page', String(targetPage));
    params.set('page_size', String(pageSize));
    if (ip.trim()) params.set('ip', ip.trim());
    if (method !== 'ALL') params.set('method', method);
    if (status.trim()) params.set('status', status.trim());
    if (uri.trim()) params.set('uri', uri.trim());
    if (domain.trim()) params.set('domain', domain.trim());
    if (spider !== 'all') params.set('spider', spider);
    if (ua.trim()) params.set('ua', ua.trim());
    if (referer.trim()) params.set('referer', referer.trim());
    if (minLatency.trim()) params.set('min_latency', minLatency.trim());
    if (onlyPost) params.set('only_post', 'true');
    if (location.trim()) params.set('location', location.trim());
    if (showLocal) params.set('show_local', 'true');
    return params.toString();
  };

  const fetchLogs = (targetPage = page) => {
    setLoading(true);
    apiFetch(`/api/v1/logs?${buildQueryParams(targetPage)}`)
      .then((res) => {
        setItems(res.items || []);
        setTotal(res.total || 0);
      })
      .catch((e) => notify(e.message, true))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchLogs(page);
  }, [siteId, timeRange, page, onlyPost, spider, method, refreshTick, showLocal, resetTick]);

  const resetFilters = () => {
    setIp('');
    setMethod('ALL');
    setStatus('');
    setUri('');
    setDomain('');
    setSpider('all');
    setUa('');
    setReferer('');
    setMinLatency('');
    setOnlyPost(false);
    setLocation('');
    setShowLocal(false);
    setPage(1);
    setResetTick((tick) => tick + 1);
  };

  const handleExportCSV = () => {
    const url = `/api/v1/logs/export.csv?${buildQueryParams(1)}`;
    window.open(url, '_blank');
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-4">
      {/* Multi-Condition Composite Search Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setPage(1);
          fetchLogs(1);
        }}
        className="g-card p-5 space-y-3.5"
      >
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3 text-xs">
          <div>
            <label className="block text-gmuted mb-1">客户端 IP</label>
            <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="如 113.68.x.x" className="g-input !py-1.5 font-mono" />
          </div>
          <div>
            <label className="block text-gmuted mb-1">请求方法</label>
            <select value={method} onChange={(e) => setMethod(e.target.value)} className="g-input !py-1.5">
              <option value="ALL">全部方法</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
              <option value="HEAD">HEAD</option>
            </select>
          </div>
          <div>
            <label className="block text-gmuted mb-1">状态码</label>
            <input
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              placeholder="200 / 404 / 500 / 5xx"
              className="g-input !py-1.5 font-mono"
            />
          </div>
          <div>
            <label className="block text-gmuted mb-1">URL 关键词</label>
            <input value={uri} onChange={(e) => setUri(e.target.value)} placeholder="/api/v2/..." className="g-input !py-1.5 font-mono" />
          </div>
          <div>
            <label className="block text-gmuted mb-1">蜘蛛筛选</label>
            <select value={spider} onChange={(e) => setSpider(e.target.value)} className="g-input !py-1.5">
              <option value="all">全部流量</option>
              <option value="human">仅真实访客</option>
              <option value="any_spider">全部搜索引擎蜘蛛</option>
              <option value="Baiduspider">百度蜘蛛</option>
              <option value="Googlebot">谷歌蜘蛛</option>
              <option value="Bingbot">必应蜘蛛</option>
              <option value="Bytespider">字节/头条蜘蛛</option>
              <option value="SogouSpider">搜狗蜘蛛</option>
              <option value="360Spider">360蜘蛛</option>
            </select>
          </div>
          <div>
            <label className="block text-gmuted mb-1">耗时大于 (ms)</label>
            <input
              type="number"
              value={minLatency}
              onChange={(e) => setMinLatency(e.target.value)}
              placeholder="例如 300"
              className="g-input !py-1.5 font-mono"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="block text-gmuted">来源归属地
            <input value={location} onChange={(e) => setLocation(e.target.value)} placeholder="国家或省份" className="g-input mt-1 !py-1.5" />
          </label>
          <div>
            <label className="block text-gmuted mb-1">访问域名 (Host)</label>
            <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="www.example.com" className="g-input !py-1.5 font-mono" />
          </div>
          <div>
            <label className="block text-gmuted mb-1">来源页面 (Referer)</label>
            <input value={referer} onChange={(e) => setReferer(e.target.value)} placeholder="baidu.com / google.com" className="g-input !py-1.5 font-mono" />
          </div>
          <div>
            <label className="block text-gmuted mb-1">User-Agent 关键词</label>
            <input value={ua} onChange={(e) => setUa(e.target.value)} placeholder="MicroMessenger / iPhone / curl" className="g-input !py-1.5 font-mono" />
          </div>
        </div>

        <div className="pt-1 flex flex-wrap items-center justify-between gap-3 border-t border-gdivider">
          <div className="flex flex-wrap items-center gap-4 text-xs pt-2">
            <label className="inline-flex min-h-11 items-center gap-2">
              <input type="checkbox" checked={showLocal} onChange={(e) => { setShowLocal(e.target.checked); setPage(1); }} />
              临时显示本机 / 内网请求
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-gtext select-none">
              <input
                type="checkbox"
                checked={onlyPost}
                onChange={(e) => {
                  setOnlyPost(e.target.checked);
                  setPage(1);
                }}
                className="rounded text-gblue"
              />
              <span>仅查看包含 POST 请求原文的日志</span>
            </label>
            <span className="text-gmuted">共检索到 <strong className="text-gtext tabular-nums">{formatNumber(total)}</strong> 条记录（点击任意行展开完整详情与 POST 原文）</span>
          </div>

          <div className="flex items-center gap-2 pt-2">
            <button type="button" onClick={resetFilters} className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
              <RotateCcw className="w-3.5 h-3.5" />
              重置
            </button>
            <button type="button" onClick={handleExportCSV} className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
              <Download className="w-3.5 h-3.5 text-gblue" />
              导出 CSV
            </button>
            <button type="submit" className="g-btn-primary !py-1.5 !px-4 !text-xs">
              <Search className="w-3.5 h-3.5" />
              组合检索
            </button>
          </div>
        </div>
      </form>

      {/* Log Stream Table */}
      <div className="g-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-4">请求时间</th>
                <th className="py-3 px-3">客户端 IP : 端口</th>
                <th className="py-3 px-3">归属地</th>
                <th className="py-3 px-3">状态</th>
                <th className="py-3 px-3">请求 URL</th>
                <th className="py-3 px-3">终端 / 蜘蛛</th>
                <th className="py-3 px-3 text-right">流量</th>
                <th className="py-3 px-3 text-right">耗时</th>
                <th className="py-3 px-4 text-right">详情</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {items.length === 0 && !loading && (
                <tr>
                  <td colSpan={9} className="py-16 text-center text-gmuted">
                    当前筛选条件下未找到匹配的访问日志
                  </td>
                </tr>
              )}
              {items.map((row) => (
                <tr
                  key={`${row.timestamp}_${row.id}`}
                  onClick={() => setSelectedEntry(row)}
                  className="hover:bg-gblue-tint/25 cursor-pointer transition"
                >
                  <td className="py-2.5 px-4 text-gmuted whitespace-nowrap">{formatUnixTime(row.timestamp)}</td>
                  <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                    <span className="font-semibold text-gtext">{row.remote_ip}</span>
                    {row.is_local_self && <span className="ml-2 g-chip">本机 / 内网 IP</span>}
                    {row.remote_port > 0 && <span className="text-gmuted">:{row.remote_port}</span>}
                  </td>
                  <td className="py-2.5 px-3 text-gmuted whitespace-nowrap">
                    {[row.province || row.country, row.isp].filter(Boolean).join(' · ')}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className={`px-2 py-0.5 rounded-full font-semibold ${statusColorClass(row.status)}`}>
                      {row.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 max-w-md">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono font-semibold text-[11px] text-gblue shrink-0">{row.method}</span>
                      <span className="font-mono text-gtext truncate" title={row.uri}>
                        {row.uri}
                      </span>
                      {row.has_post_body && (
                        <span className="px-1.5 py-0.5 rounded bg-gyellow-tint text-[#B06000] text-[10px] font-semibold shrink-0 inline-flex items-center gap-0.5">
                          <FileText className="w-2.5 h-2.5" />
                          POST原文
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    {row.spider_label ? (
                      <span className="text-gblue font-medium">🕷️ {row.spider_label}</span>
                    ) : (
                      <span className="text-gmuted">
                        {row.os} · {row.browser}
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">{formatBytes(row.bytes_sent)}</td>
                  <td
                    className={`py-2.5 px-3 text-right whitespace-nowrap ${
                      row.request_time_ms > 500 ? 'text-gred font-semibold' : 'text-gmuted'
                    }`}
                  >
                    {row.request_time_ms > 0 ? `${row.request_time_ms.toFixed(1)} ms` : '-'}
                  </td>
                  <td
                    className="py-2.5 px-4 text-right whitespace-nowrap"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="inline-flex items-center gap-2">
                      <button
                        onClick={() => setSelectedEntry(row)}
                        className="text-gblue hover:underline inline-flex items-center gap-0.5"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        详情
                      </button>
                      {!row.is_local_self && <button
                        onClick={() => onBlockIP(row.remote_ip)}
                        title="拉黑该 IP"
                        aria-label={`拉黑 ${row.remote_ip}`}
                        className="text-gmuted hover:text-gred"
                      >
                        <ShieldBan className="w-3.5 h-3.5" />
                      </button>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-5 py-3 border-t border-gdivider bg-gsurface/50 flex items-center justify-between text-xs">
          <span className="text-gmuted">
            第 {page} / {totalPages} 页（每页 {pageSize} 条）
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="g-btn-secondary !py-1 !px-3 !text-xs"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              上一页
            </button>
            <button
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="g-btn-secondary !py-1 !px-3 !text-xs"
            >
              下一页
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      <LogDetailDrawer
        entry={selectedEntry}
        onClose={() => setSelectedEntry(null)}
        onBlockIP={(target) => {
          setSelectedEntry(null);
          onBlockIP(target);
        }}
      />
    </div>
  );
};

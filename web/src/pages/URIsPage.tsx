import React, { useEffect, useState } from 'react';
import { Search, Flame, HardDriveDownload, Gauge } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatBytes, formatNumber, TimeRangeState } from '../api';
import { SlidingTabs } from '../components/MotionPrimitives';

export const URIsPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onJumpLogs: (filter: { uri?: string }) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onJumpLogs, notify }) => {
  const [items, setItems] = useState<any[]>([]);
  const [sortBy, setSortBy] = useState<'requests' | 'bytes' | 'latency'>('requests');
  const [search, setSearch] = useState('');
  const [keyword, setKeyword] = useState('');
  const [filter, setFilter] = useState('all');

  const load = () => {
    const q = `${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&sort=${sortBy}&search=${encodeURIComponent(keyword)}&filter=${filter}`;
    apiFetch<{ items: any[] }>(`/api/v1/uris?${q}`)
      .then((res) => setItems(res.items || []))
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    load();
  }, [siteId, timeRange, sortBy, refreshTick, filter, keyword]);

  return (
    <div className="g-card overflow-hidden">
      <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
        <SlidingTabs<typeof sortBy>
          layoutId="uris-sort-tabs"
          value={sortBy}
          onChange={setSortBy}
          options={[
            {
              key: 'requests',
              label: (
                <>
                  <Flame className="w-3.5 h-3.5" />
                  热点受访 URL 排行
                </>
              ),
            },
            {
              key: 'bytes',
              label: (
                <>
                  <HardDriveDownload className="w-3.5 h-3.5" />
                  大流量消耗 URL 排行
                </>
              ),
            },
            {
              key: 'latency',
              label: (
                <>
                  <Gauge className="w-3.5 h-3.5" />
                  慢响应耗时瓶颈诊断
                </>
              ),
            },
          ]}
        />

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setKeyword(search.trim());
          }}
          className="flex flex-wrap items-end gap-2 text-xs"
        >
          <label>请求类型<select className="g-input !py-1.5" value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="all">全部请求</option>
            <option value="errors">含 4xx / 5xx</option>
            <option value="slow">平均耗时超过 200 ms</option>
          </select></label>
          <input
            aria-label="URL 路径关键词"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="过滤 URL 路径关键词..."
            className="g-input !w-56 !py-1.5 font-mono text-xs"
          />
          <button type="submit" className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
            <Search className="w-3.5 h-3.5" />
            筛选
          </button>
        </form>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs tabular-nums">
          <thead className="bg-gsurface border-b border-gdivider text-gmuted">
            <tr>
              <th className="py-3 px-4">#</th>
              <th className="py-3 px-4">受访 URL 路径</th>
              <th className="py-3 px-3 text-right">总请求数</th>
              <th className="py-3 px-3 text-right">浏览量 (PV)</th>
              <th className="py-3 px-3 text-right">消耗总流量</th>
              <th className="py-3 px-3 text-right">平均耗时</th>
              <th className="py-3 px-3 text-right">峰值耗时</th>
              <th className="py-3 px-3 text-right">4xx / 5xx</th>
              <th className="py-3 px-4 text-right">明细</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gdivider">
            {items.length === 0 && (
              <tr>
                <td colSpan={9} className="py-14 text-center text-gmuted">
                  暂无 URL 访问统计数据
                </td>
              </tr>
            )}
            {items.map((u, idx) => (
              <tr key={u.uri} className="hover:bg-gsurface/60">
                <td className="py-3 px-4 text-gmuted">{idx + 1}</td>
                <td className="py-3 px-4 font-mono text-gtext break-all max-w-md">{u.uri}</td>
                <td className="py-3 px-3 text-right font-semibold">{formatNumber(u.requests)}</td>
                <td className="py-3 px-3 text-right">{formatNumber(u.pv)}</td>
                <td className="py-3 px-3 text-right font-medium">{formatBytes(u.bytes_sent)}</td>
                <td
                  className={`py-3 px-3 text-right font-medium ${
                    u.avg_latency_ms > 500 ? 'text-gred' : u.avg_latency_ms > 200 ? 'text-[#B06000]' : 'text-ggreen'
                  }`}
                >
                  {u.avg_latency_ms.toFixed(1)} ms
                </td>
                <td className="py-3 px-3 text-right text-gmuted">{u.max_latency_ms.toFixed(1)} ms</td>
                <td className="py-3 px-3 text-right">
                  <span>{formatNumber(u.error_4xx)}</span>
                  <span className="text-gmuted"> / </span>
                  <span className={u.error_5xx > 0 ? 'text-gred font-semibold' : 'text-gmuted'}>
                    {formatNumber(u.error_5xx)}
                  </span>
                </td>
                <td className="py-3 px-4 text-right">
                  <button onClick={() => onJumpLogs({ uri: u.uri })} className="text-gblue hover:underline font-medium">
                    查看日志
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

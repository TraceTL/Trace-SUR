import React, { useEffect, useState } from 'react';
import { ShieldBan, Search, MapPin } from 'lucide-react';
import {
  apiFetch,
  buildTimeQuery,
  formatBytes,
  formatNumber,
  formatUnixTime,
  GOOGLE_PALETTE,
  TimeRangeState,
} from '../api';
import { SlidingTabs } from '../components/MotionPrimitives';

export const IPsPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onBlockIP: (ip: string) => void;
  onJumpLogs: (filter: { ip?: string }) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onBlockIP, onJumpLogs, notify }) => {
  const [data, setData] = useState<{ items: any[]; provinces: any[]; countries: any[]; isps: any[] }>({
    items: [],
    provinces: [],
    countries: [],
    isps: [],
  });
  const [sortBy, setSortBy] = useState<'requests' | 'bytes' | 'errors'>('requests');
  const [query, setQuery] = useState({ search: '', location: '', isp: '' });
  const [filters, setFilters] = useState(query);
  const [role, setRole] = useState('all');
  const [showLocal, setShowLocal] = useState(false);
  const [geoTab, setGeoTab] = useState<'provinces' | 'countries' | 'isps'>('provinces');

  useEffect(() => {
    const controller = new AbortController();
    const q = new URLSearchParams(buildTimeQuery(timeRange));
    Object.entries({ ...filters, site_id: siteId, sort: sortBy, role, show_local: String(showLocal) }).forEach(([key, value]) => q.set(key, value));
    apiFetch(`/api/v1/ips?${q}`, { signal: controller.signal })
      .then((res) =>
        setData({
          items: res.items || [],
          provinces: res.provinces || [],
          countries: res.countries || [],
          isps: res.isps || [],
        })
      )
      .catch((e) => { if (!controller.signal.aborted) notify(e.message, true); });
    return () => controller.abort();
  }, [siteId, timeRange, sortBy, refreshTick, filters, role, showLocal]);

  const geoList = data[geoTab] || [];
  const maxGeo = geoList[0]?.requests || 1;

  return (
    <div className="space-y-5">
      {/* Geographic & ISP Distribution Strip */}
      <div className="g-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2">
            <MapPin className="w-4 h-4 text-gblue" />
            <h3 className="text-sm font-semibold text-gtext">离线 IP 归属地与网络运营商分布（ip2region 引擎）</h3>
          </div>
          <SlidingTabs<typeof geoTab>
            layoutId="ips-geo-tabs"
            size="xs"
            value={geoTab}
            onChange={setGeoTab}
            options={[
              { key: 'provinces', label: '中国省份分布' },
              { key: 'countries', label: '全球国家/地区' },
              { key: 'isps', label: '运营商占比' },
            ]}
          />
        </div>

        {geoList.length === 0 ? (
          <div className="py-8 text-center text-xs text-gmuted">暂无归属地聚合记录</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-3">
            {geoList.slice(0, 12).map((g: any, idx: number) => (
              <button type="button" key={g.name} className="min-h-11 rounded px-2 text-left text-xs tabular-nums hover:bg-gsurface"
                aria-pressed={filters[geoTab === 'isps' ? 'isp' : 'location'] === g.name}
                onClick={() => {
                  const key = geoTab === 'isps' ? 'isp' : 'location';
                  const value = filters[key] === g.name ? '' : g.name;
                  setQuery({ ...query, [key]: value });
                  setFilters({ ...filters, [key]: value });
                }}>
                <div className="flex justify-between mb-1">
                  <span className="font-medium text-gtext">
                    {idx + 1}. {g.name}
                  </span>
                  <span className="text-gmuted">
                    {formatNumber(g.requests)} ({g.percentage?.toFixed(1)}%)
                  </span>
                </div>
                <div className="h-1.5 bg-gsurface rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${Math.max(4, (g.requests / maxGeo) * 100)}%`,
                      backgroundColor: GOOGLE_PALETTE[idx % GOOGLE_PALETTE.length],
                    }}
                  />
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Top IP Table */}
      <div className="g-card overflow-hidden">
        <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <SlidingTabs<typeof sortBy>
            layoutId="ips-sort-tabs"
            value={sortBy}
            onChange={setSortBy}
            options={[
              { key: 'requests', label: '按高频请求排序' },
              { key: 'bytes', label: '按流量消耗排序' },
              { key: 'errors', label: '按异常错误数排序' },
            ]}
          />

          <form onSubmit={(e) => { e.preventDefault(); setFilters({ ...query }); }} className="flex flex-wrap items-end gap-2 text-xs">
            <label>来源 IP<input value={query.search} onChange={(e) => setQuery({ ...query, search: e.target.value })} className="g-input !w-36 !py-1.5" /></label>
            <label>归属地<input value={query.location} onChange={(e) => setQuery({ ...query, location: e.target.value })} className="g-input !w-36 !py-1.5" /></label>
            <label>运营商<input value={query.isp} onChange={(e) => setQuery({ ...query, isp: e.target.value })} className="g-input !w-36 !py-1.5" /></label>
            <label>身份<select value={role} onChange={(e) => setRole(e.target.value)} className="g-input !py-1.5">
              <option value="all">全部</option><option value="human">非蜘蛛访客</option><option value="spider">蜘蛛</option><option value="blocked">已封禁</option>
            </select></label>
            <button type="submit" className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
              <Search className="w-3.5 h-3.5" />
              查询
            </button>
          </form>
          <label className="inline-flex min-h-11 items-center gap-2 text-xs">
            <input type="checkbox" checked={showLocal} onChange={(e) => setShowLocal(e.target.checked)} />
            临时显示本机 / 内网请求
          </label>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-4">#</th>
                <th className="py-3 px-4">来源客户端 IP</th>
                <th className="py-3 px-3">归属地与运营商</th>
                <th className="py-3 px-3 text-right">总请求数</th>
                <th className="py-3 px-3 text-right">占比</th>
                <th className="py-3 px-3 text-right">消耗流量</th>
                <th className="py-3 px-3 text-right">4xx/5xx 错误</th>
                <th className="py-3 px-3">最近访问</th>
                <th className="py-3 px-4 text-right">安全联动</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-14 text-center text-gmuted">
                    未查询到匹配的访问 IP 记录
                  </td>
                </tr>
              )}
              {data.items.map((item, idx) => (
                <tr key={item.ip} className="hover:bg-gsurface/60">
                  <td className="py-3 px-4 text-gmuted">{idx + 1}</td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-gtext">{item.ip}</span>
                      {item.is_local_self && <span className="g-chip">本机 / 内网 IP</span>}
                      {item.spider_name && (
                        <span className="px-2 py-0.5 rounded-full bg-gblue-tint text-gblue text-[10px] font-medium">
                          {item.spider_name}
                        </span>
                      )}
                      {item.is_blocked && (
                        <span className="px-2 py-0.5 rounded-full bg-gred-tint text-gred text-[10px] font-semibold">
                          已封禁
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-3 px-3 text-gmuted">
                    {[item.country, item.province, item.city].filter(Boolean).join(' ')}
                    {item.isp && <span className="text-gtext ml-1.5">· {item.isp}</span>}
                  </td>
                  <td className="py-3 px-3 text-right font-semibold text-gtext">{formatNumber(item.requests)}</td>
                  <td className="py-3 px-3 text-right text-gmuted">{item.percentage.toFixed(1)}%</td>
                  <td className="py-3 px-3 text-right">{formatBytes(item.bytes_sent)}</td>
                  <td className={`py-3 px-3 text-right ${item.error_count > 10 ? 'text-gred font-semibold' : ''}`}>
                    {formatNumber(item.error_count)}
                  </td>
                  <td className="py-3 px-3 text-gmuted">{formatUnixTime(item.last_seen)}</td>
                  <td className="py-3 px-4 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        onClick={() => onJumpLogs({ ip: item.ip })}
                        className="text-gblue hover:underline font-medium"
                      >
                        访问轨迹
                      </button>
                      {!item.is_blocked && !item.is_local_self && (
                        <button
                          onClick={() => onBlockIP(item.ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-gred-tint text-gred hover:bg-gred hover:text-white transition font-medium"
                        >
                          <ShieldBan className="w-3 h-3" />
                          拉黑
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

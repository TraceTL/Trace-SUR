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
  const [search, setSearch] = useState('');
  const [geoTab, setGeoTab] = useState<'provinces' | 'countries' | 'isps'>('provinces');

  const loadData = () => {
    const q = `${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&sort=${sortBy}&search=${encodeURIComponent(search)}`;
    apiFetch(`/api/v1/ips?${q}`)
      .then((res) =>
        setData({
          items: res.items || [],
          provinces: res.provinces || [],
          countries: res.countries || [],
          isps: res.isps || [],
        })
      )
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    loadData();
  }, [siteId, timeRange, sortBy, refreshTick]);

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
          <SlidingTabs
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
              <div key={g.name} className="text-xs tabular-nums">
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
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Top IP Table */}
      <div className="g-card overflow-hidden">
        <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <SlidingTabs
            layoutId="ips-sort-tabs"
            value={sortBy}
            onChange={setSortBy}
            options={[
              { key: 'requests', label: '按高频请求排序' },
              { key: 'bytes', label: '按流量消耗排序' },
              { key: 'errors', label: '按异常错误数排序' },
            ]}
          />

          <form
            onSubmit={(e) => {
              e.preventDefault();
              loadData();
            }}
            className="flex items-center gap-2"
          >
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索来源 IP..."
              className="g-input !w-52 !py-1.5 font-mono text-xs"
            />
            <button type="submit" className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
              <Search className="w-3.5 h-3.5" />
              查询
            </button>
          </form>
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
                      {!item.is_blocked && (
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

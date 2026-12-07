import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import { AlertOctagon, ShieldBan, Search, FileWarning } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatNumber, TimeRangeState } from '../api';
import { EChartBox } from '../components/EChartBox';

export const ErrorsPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onBlockIP: (ip: string) => void;
  onJumpLogs: (filter: { status?: string; uri?: string }) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onBlockIP, onJumpLogs, notify }) => {
  const [data, setData] = useState<any>(null);
  const [level, setLevel] = useState('all');
  const [keyword, setKeyword] = useState('');

  const load = () => {
    const q = `${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&level=${level}&keyword=${encodeURIComponent(keyword)}`;
    apiFetch(`/api/v1/errors?${q}`)
      .then(setData)
      .catch((e) => notify(e.message, true));
  };

  useEffect(() => {
    load();
  }, [siteId, timeRange, level, refreshTick]);

  const chartOption = useMemo<EChartsOption>(() => {
    const trend = data?.trend || [];
    return {
      tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, textStyle: { color: '#5F6368', fontSize: 12 } },
      grid: { top: 18, left: 16, right: 18, bottom: 34, containLabel: true },
      xAxis: {
        type: 'category',
        data: trend.map((t: any) => t.time_bucket),
        axisLine: { lineStyle: { color: '#E8EAED' } },
        axisLabel: { color: '#5F6368', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#F1F3F4' } },
        axisLabel: { color: '#5F6368', fontSize: 11 },
      },
      series: [
        {
          name: '4xx 客户端错误 (403/404)',
          type: 'bar',
          stack: 'err',
          itemStyle: { color: '#FBBC04', borderRadius: [2, 2, 0, 0] },
          data: trend.map((t: any) => t.error_4xx || 0),
        },
        {
          name: '5xx 服务端异常 (500/502/504)',
          type: 'bar',
          stack: 'err',
          itemStyle: { color: '#EA4335', borderRadius: [3, 3, 0, 0] },
          data: trend.map((t: any) => t.error_5xx || 0),
        },
      ],
    };
  }, [data]);

  const levelBadge = (lvl: string) => {
    if (lvl === 'crit' || lvl === 'emerg' || lvl === 'alert') return 'bg-gred-tint text-gred';
    if (lvl === 'error') return 'bg-gred-tint text-gred';
    if (lvl === 'warn') return 'bg-gyellow-tint text-[#B06000]';
    return 'bg-gsurface text-gmuted';
  };

  return (
    <div className="space-y-5">
      {/* Top KPI & Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-4 space-y-4">
          <div className="g-card p-5 border-l-4 border-l-gyellow">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-gmuted">4xx 客户端错误总数</span>
              <button onClick={() => onJumpLogs({ status: '4xx' })} className="text-xs text-gblue hover:underline">
                查看 4xx 日志
              </button>
            </div>
            <div className="text-2xl font-bold text-gtext mt-2 tabular-nums">{formatNumber(data?.error_4xx || 0)}</div>
            <p className="text-xs text-gmuted mt-1">常用于发现死链 (404) 或后台敏感路径扫描探测</p>
          </div>

          <div className="g-card p-5 border-l-4 border-l-gred">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-gmuted">5xx 服务端致命错误总数</span>
              <button onClick={() => onJumpLogs({ status: '5xx' })} className="text-xs text-gred hover:underline font-medium">
                排查 5xx 与 POST 原文
              </button>
            </div>
            <div className="text-2xl font-bold text-gred mt-2 tabular-nums">{formatNumber(data?.error_5xx || 0)}</div>
            <p className="text-xs text-gmuted mt-1">包含 500 代码异常、502 上游宕机、504 网关超时</p>
          </div>
        </div>

        <div className="g-card p-5 lg:col-span-8">
          <h3 className="text-sm font-semibold text-gtext mb-2">4xx / 5xx 错误请求分时聚合趋势</h3>
          <EChartBox option={chartOption} height={215} />
        </div>
      </div>

      {/* Top Error URLs & Top Error IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="g-card overflow-hidden">
          <div className="px-5 py-3.5 border-b border-gdivider flex items-center gap-2">
            <AlertOctagon className="w-4 h-4 text-gred" />
            <h3 className="text-sm font-semibold text-gtext">高频报错 URL 排行榜</h3>
          </div>
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-gsurface border-b border-gdivider text-gmuted sticky top-0">
                <tr>
                  <th className="py-2.5 px-4">URL 路径</th>
                  <th className="py-2.5 px-3 text-right">4xx</th>
                  <th className="py-2.5 px-3 text-right">5xx</th>
                  <th className="py-2.5 px-4 text-right">定位</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gdivider">
                {(data?.top_error_uris || []).map((u: any) => (
                  <tr key={u.uri} className="hover:bg-gsurface/60">
                    <td className="py-2.5 px-4 font-mono break-all">{u.uri}</td>
                    <td className="py-2.5 px-3 text-right text-[#B06000]">{formatNumber(u.error_4xx)}</td>
                    <td className="py-2.5 px-3 text-right text-gred font-semibold">{formatNumber(u.error_5xx)}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        onClick={() => onJumpLogs({ uri: u.uri, status: 'err' })}
                        className="text-gblue hover:underline"
                      >
                        检索
                      </button>
                    </td>
                  </tr>
                ))}
                {!data?.top_error_uris?.length && (
                  <tr>
                    <td colSpan={4} className="py-10 text-center text-gmuted">
                      无报错 URL 记录
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="g-card overflow-hidden">
          <div className="px-5 py-3.5 border-b border-gdivider flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-gyellow" />
            <h3 className="text-sm font-semibold text-gtext">触发异常最多的可疑扫描 IP</h3>
          </div>
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-gsurface border-b border-gdivider text-gmuted sticky top-0">
                <tr>
                  <th className="py-2.5 px-4">来源 IP</th>
                  <th className="py-2.5 px-3">归属地</th>
                  <th className="py-2.5 px-3 text-right">异常次数</th>
                  <th className="py-2.5 px-4 text-right">处置</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gdivider">
                {(data?.top_error_ips || [])
                  .filter((i: any) => i.error_count > 0)
                  .map((ip: any) => (
                    <tr key={ip.ip} className="hover:bg-gsurface/60">
                      <td className="py-2.5 px-4 font-mono font-semibold">{ip.ip}</td>
                      <td className="py-2.5 px-3 text-gmuted">
                        {[ip.country, ip.province, ip.isp].filter(Boolean).join(' ')}
                      </td>
                      <td className="py-2.5 px-3 text-right text-gred font-semibold">
                        {formatNumber(ip.error_count)}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {ip.is_blocked ? (
                          <span className="text-gmuted">已封禁</span>
                        ) : (
                          <button onClick={() => onBlockIP(ip.ip)} className="text-gred hover:underline font-medium">
                            一键封禁
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Live Nginx error.log Viewer */}
      <div className="g-card overflow-hidden">
        <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <FileWarning className="w-4 h-4 text-gblue" />
            <div>
              <h3 className="text-sm font-semibold text-gtext">Nginx 底层错误日志阅读器 (error.log)</h3>
              {data?.error_log_path && (
                <div className="text-[11px] text-gmuted font-mono">{data.error_log_path}</div>
              )}
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              load();
            }}
            className="flex flex-wrap items-center gap-2 text-xs"
          >
            <select value={level} onChange={(e) => setLevel(e.target.value)} className="g-input !w-32 !py-1.5">
              <option value="all">全部级别</option>
              <option value="crit">crit / 严重</option>
              <option value="error">error / 错误</option>
              <option value="warn">warn / 警告</option>
            </select>
            <input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="过滤 upstream / 报错信息..."
              className="g-input !w-56 !py-1.5 font-mono"
            />
            <button type="submit" className="g-btn-secondary !py-1.5 !px-3.5">
              <Search className="w-3.5 h-3.5" />
              过滤
            </button>
          </form>
        </div>

        <div className="divide-y divide-gdivider max-h-96 overflow-y-auto text-xs">
          {(data?.nginx_errors || []).length === 0 ? (
            <div className="py-12 text-center text-gmuted">当前站点 error.log 暂无错误输出或路径未产生报错</div>
          ) : (
            (data.nginx_errors as any[]).map((line, idx) => (
              <div key={idx} className="p-4 hover:bg-gsurface/60 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`px-2 py-0.5 rounded font-mono font-semibold uppercase text-[10px] ${levelBadge(line.level)}`}>
                    {line.level}
                  </span>
                  <span className="font-mono text-gmuted">{line.timestamp}</span>
                  {line.client_ip && <span className="font-mono text-gtext">Client: {line.client_ip}</span>}
                  {line.upstream && <span className="font-mono text-gblue">Upstream: {line.upstream}</span>}
                </div>
                <div className="font-mono text-gtext break-all">{line.message}</div>
                {line.request && <div className="font-mono text-gmuted">Request: {line.request}</div>}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};

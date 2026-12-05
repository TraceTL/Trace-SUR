import React, { useEffect, useMemo, useState } from 'react';
import { Bot, Search } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatBytes, formatNumber, GOOGLE_PALETTE, TimeRangeState } from '../api';
import { EChartBox } from '../components/EChartBox';

export const SpidersPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onJumpLogs: (filter: { spider?: string }) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onJumpLogs, notify }) => {
  const [data, setData] = useState<{ items: any[]; series: Record<string, number[]>; buckets: string[] }>({
    items: [],
    series: {},
    buckets: [],
  });

  useEffect(() => {
    apiFetch(`/api/v1/spiders?${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}`)
      .then((res) => setData({ items: res.items || [], series: res.series || {}, buckets: res.buckets || [] }))
      .catch((e) => notify(e.message, true));
  }, [siteId, timeRange, refreshTick]);

  const totalCrawl = data.items.reduce((acc, s) => acc + s.requests, 0);
  const totalBytes = data.items.reduce((acc, s) => acc + s.bytes_sent, 0);
  const total2xx = data.items.reduce((acc, s) => acc + s.status_2xx, 0);
  const okRate = totalCrawl > 0 ? ((total2xx * 100) / totalCrawl).toFixed(1) : '100.0';

  const pieOption = useMemo(() => {
    return {
      color: GOOGLE_PALETTE,
      tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { color: '#5F6368', fontSize: 12 } },
      series: [
        {
          type: 'pie',
          radius: ['48%', '72%'],
          center: ['50%', '44%'],
          label: { formatter: '{b}: {d}%', fontSize: 11, color: '#202124' },
          data: data.items.map((i) => ({ name: i.spider_label || i.spider_name, value: i.requests })),
        },
      ],
    };
  }, [data.items]);

  const lineOption = useMemo(() => {
    const topSpiders = data.items.slice(0, 6);
    return {
      color: GOOGLE_PALETTE,
      tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, textStyle: { color: '#5F6368', fontSize: 12 } },
      grid: { top: 18, left: 16, right: 18, bottom: 34, containLabel: true },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: data.buckets,
        axisLine: { lineStyle: { color: '#E8EAED' } },
        axisLabel: { color: '#5F6368', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#F1F3F4' } },
        axisLabel: { color: '#5F6368', fontSize: 11 },
      },
      series: topSpiders.map((sp) => ({
        name: sp.spider_label || sp.spider_name,
        type: 'line',
        smooth: 0.25,
        showSymbol: false,
        lineStyle: { width: 2 },
        data: data.series[sp.spider_name] || new Array(data.buckets.length).fill(0),
      })),
    };
  }, [data]);

  return (
    <div className="space-y-5">
      {/* Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <SummaryCard label="蜘蛛总抓取次数" val={formatNumber(totalCrawl)} sub="各大搜索引擎爬虫总计" />
        <SummaryCard label="活跃搜索引擎种类" val={`${data.items.length} 类`} sub="百度 / 谷歌 / 必应 / 头条等" />
        <SummaryCard label="抓取 2xx 健康率" val={`${okRate}%`} sub="评估站点对 SEO 友好度" />
        <SummaryCard label="爬虫消耗总流量" val={formatBytes(totalBytes)} sub="蜘蛛抓取响应总带宽" />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="g-card p-5 lg:col-span-5">
          <h3 className="text-sm font-semibold text-gtext mb-2">各搜索引擎蜘蛛抓取占比</h3>
          {data.items.length === 0 ? (
            <EmptyHint text="所选时段暂无蜘蛛访问记录" />
          ) : (
            <EChartBox option={pieOption} height={270} />
          )}
        </div>
        <div className="g-card p-5 lg:col-span-7">
          <h3 className="text-sm font-semibold text-gtext mb-2">各大蜘蛛抓取频次分时趋势</h3>
          {data.items.length === 0 ? (
            <EmptyHint text="所选时段暂无蜘蛛趋势数据" />
          ) : (
            <EChartBox option={lineOption} height={270} />
          )}
        </div>
      </div>

      {/* Spider Breakdown Table */}
      <div className="g-card overflow-hidden">
        <div className="px-5 py-4 border-b border-gdivider flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-gblue" />
            <h3 className="text-sm font-semibold text-gtext">搜索引擎蜘蛛抓取明细与状态码诊断</h3>
          </div>
          <button
            onClick={() => onJumpLogs({ spider: 'any_spider' })}
            className="text-xs text-gblue hover:underline inline-flex items-center gap-1"
          >
            <Search className="w-3.5 h-3.5" />
            查看全部蜘蛛实时抓取日志
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-5">搜索引擎蜘蛛</th>
                <th className="py-3 px-4 text-right">抓取次数</th>
                <th className="py-3 px-4 text-right">占比</th>
                <th className="py-3 px-4 text-right">抓取流量</th>
                <th className="py-3 px-4 text-right">2xx 成功</th>
                <th className="py-3 px-4 text-right">3xx 重定向</th>
                <th className="py-3 px-4 text-right">4xx 死链</th>
                <th className="py-3 px-4 text-right">5xx 报错</th>
                <th className="py-3 px-5 text-right">轨迹</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-gmuted">
                    暂无搜索引擎爬虫记录
                  </td>
                </tr>
              )}
              {data.items.map((sp) => (
                <tr key={sp.spider_name} className="hover:bg-gsurface/60">
                  <td className="py-3 px-5 font-medium text-gtext">
                    {sp.spider_label} <span className="text-gmuted font-mono ml-1">({sp.spider_name})</span>
                  </td>
                  <td className="py-3 px-4 text-right font-semibold">{formatNumber(sp.requests)}</td>
                  <td className="py-3 px-4 text-right text-gblue font-medium">{sp.percentage.toFixed(1)}%</td>
                  <td className="py-3 px-4 text-right">{formatBytes(sp.bytes_sent)}</td>
                  <td className="py-3 px-4 text-right text-ggreen">{formatNumber(sp.status_2xx)}</td>
                  <td className="py-3 px-4 text-right">{formatNumber(sp.status_3xx)}</td>
                  <td className="py-3 px-4 text-right text-[#B06000]">{formatNumber(sp.status_4xx)}</td>
                  <td className="py-3 px-4 text-right text-gred font-medium">{formatNumber(sp.status_5xx)}</td>
                  <td className="py-3 px-5 text-right">
                    <button
                      onClick={() => onJumpLogs({ spider: sp.spider_name })}
                      className="text-gblue hover:underline font-medium"
                    >
                      查看日志
                    </button>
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

const SummaryCard: React.FC<{ label: string; val: string; sub: string }> = ({ label, val, sub }) => (
  <div className="g-card p-5">
    <div className="text-xs text-gmuted">{label}</div>
    <div className="text-2xl font-semibold text-gtext mt-1.5 tabular-nums">{val}</div>
    <div className="text-xs text-gmuted mt-1.5">{sub}</div>
  </div>
);

const EmptyHint: React.FC<{ text: string }> = ({ text }) => (
  <div className="h-[250px] flex items-center justify-center text-xs text-gmuted">{text}</div>
);

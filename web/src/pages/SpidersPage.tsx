import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import { Bot, Search, CheckCircle2, AlertOctagon, ShieldBan } from 'lucide-react';
import { apiFetch, buildTimeQuery, formatBytes, formatNumber, formatUnixTime, GOOGLE_PALETTE, TimeRangeState } from '../api';
import { EChartBox } from '../components/EChartBox';

export const SpidersPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onJumpLogs: (filter: { spider?: string; ip?: string }) => void;
  onBlockIP: (ip: string) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onJumpLogs, onBlockIP, notify }) => {
  const [data, setData] = useState<{
    items: any[];
    series: Record<string, number[]>;
    buckets: string[];
    fake_ips: any[];
  }>({
    items: [],
    series: {},
    buckets: [],
    fake_ips: [],
  });
  const [fakeSearch, setFakeSearch] = useState({ ip: '', location: '' });
  const [fakeQuery, setFakeQuery] = useState(fakeSearch);

  useEffect(() => {
    const params = new URLSearchParams({ fake_ip: fakeQuery.ip, fake_location: fakeQuery.location });
    apiFetch(`/api/v1/spiders?${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&${params}`)
      .then((res) =>
        setData({
          items: res.items || [],
          series: res.series || {},
          buckets: res.buckets || [],
          fake_ips: res.fake_ips || [],
        })
      )
      .catch((e) => notify(e.message, true));
  }, [siteId, timeRange, refreshTick, fakeQuery]);

  const totalCrawl = data.items.reduce((acc, s) => acc + (s.requests || 0), 0);
  const totalVerified = data.items.reduce((acc, s) => acc + (s.verified_requests || 0), 0);
  const totalFake = data.items.reduce((acc, s) => acc + (s.fake_requests || 0), 0);
  const totalBytes = data.items.reduce((acc, s) => acc + (s.bytes_sent || 0), 0);
  const total2xx = data.items.reduce((acc, s) => acc + (s.status_2xx || 0), 0);
  const okRate = totalCrawl > 0 ? ((total2xx * 100) / totalCrawl).toFixed(1) : '100.0';

  const pieOption = useMemo<EChartsOption>(() => {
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

  const lineOption = useMemo<EChartsOption>(() => {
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
      {/* Summary Strip with True vs Fake Spider Dual Verification */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <SummaryCard label="蜘蛛总抓取次数" val={formatNumber(totalCrawl)} sub="各大搜索引擎爬虫总计" />
        <SummaryCard
          label="✅ 已核验真蜘蛛"
          val={formatNumber(totalVerified)}
          sub="通过官方 IP 段 / FCrDNS 核验"
          accent="text-ggreen"
        />
        <SummaryCard
          label="❌ 捕获冒牌假蜘蛛"
          val={formatNumber(totalFake)}
          sub="伪造百度/谷歌 UA 的非官方爬虫"
          accent={totalFake > 0 ? 'text-gred' : 'text-gtext'}
        />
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
        <div className="px-5 py-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-gblue" />
              <h3 className="text-sm font-semibold text-gtext">搜索引擎真假蜘蛛核验明细与状态码诊断</h3>
            </div>
            <p className="text-[11px] text-gmuted mt-0.5">
              内置百度、Google、必应、头条、搜狗、360、神马等官方蜘蛛 CIDR 库 + 异步 FCrDNS 反向解析核验
            </p>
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
                <th className="py-3 px-3 text-right">总抓取</th>
                <th className="py-3 px-3 text-right">真蜘蛛核验</th>
                <th className="py-3 px-3 text-right">伪装假蜘蛛</th>
                <th className="py-3 px-3 text-right">占比</th>
                <th className="py-3 px-3 text-right">抓取流量</th>
                <th className="py-3 px-3 text-right">2xx 成功</th>
                <th className="py-3 px-3 text-right">4xx 死链</th>
                <th className="py-3 px-3 text-right">5xx 报错</th>
                <th className="py-3 px-5 text-right">轨迹</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={10} className="py-12 text-center text-gmuted">
                    暂无搜索引擎爬虫记录
                  </td>
                </tr>
              )}
              {data.items.map((sp) => (
                <tr key={sp.spider_name} className="hover:bg-gsurface/60">
                  <td className="py-3 px-5 font-medium text-gtext">
                    {sp.spider_label} <span className="text-gmuted font-mono ml-1">({sp.spider_name})</span>
                  </td>
                  <td className="py-3 px-3 text-right font-semibold">{formatNumber(sp.requests)}</td>
                  <td className="py-3 px-3 text-right">
                    <span className="inline-flex items-center gap-1 text-ggreen font-semibold">
                      <CheckCircle2 className="w-3 h-3" />
                      {formatNumber(sp.verified_requests || 0)}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-right">
                    {sp.fake_requests > 0 ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-gred-tint text-gred font-semibold">
                        <AlertOctagon className="w-3 h-3" />
                        {formatNumber(sp.fake_requests)}
                      </span>
                    ) : (
                      <span className="text-gmuted">0</span>
                    )}
                  </td>
                  <td className="py-3 px-3 text-right text-gblue font-medium">{sp.percentage.toFixed(1)}%</td>
                  <td className="py-3 px-3 text-right">{formatBytes(sp.bytes_sent)}</td>
                  <td className="py-3 px-3 text-right text-ggreen">{formatNumber(sp.status_2xx)}</td>
                  <td className="py-3 px-3 text-right text-[#B06000]">{formatNumber(sp.status_4xx)}</td>
                  <td className="py-3 px-3 text-right text-gred font-medium">{formatNumber(sp.status_5xx)}</td>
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

      {/* Spoofed Fake Spider IPs Table */}
      <div className="g-card overflow-hidden">
        <div className="px-5 py-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <AlertOctagon className="w-4 h-4 text-gred" />
              <h3 className="text-sm font-semibold text-gtext">
                疑似冒牌「假蜘蛛」来源 IP 名单（共 {data.fake_ips.length} 个伪装爬虫 IP）
              </h3>
            </div>
            <p className="text-[11px] text-gmuted mt-0.5">
              以下 IP 在 User-Agent 中冒充百度/Google/必应官方爬虫，但未能通过官方网段及反向 DNS 核验，可一键封禁其 80/443 访问（也可在全局防御设置开启「自动拦截假蜘蛛」）
            </p>
          </div>
          <form className="flex flex-wrap items-end gap-2 text-xs" onSubmit={(e) => { e.preventDefault(); setFakeQuery({ ...fakeSearch }); }}>
            <label>来源 IP<input className="g-input !py-1.5" value={fakeSearch.ip} onChange={(e) => setFakeSearch({ ...fakeSearch, ip: e.target.value })} /></label>
            <label>归属地<input className="g-input !py-1.5" value={fakeSearch.location} onChange={(e) => setFakeSearch({ ...fakeSearch, location: e.target.value })} /></label>
            <button type="submit" className="g-btn-secondary !text-xs">查询</button>
          </form>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-5">伪装来源 IP</th>
                <th className="py-3 px-4">冒充蜘蛛身份</th>
                <th className="py-3 px-4">真实归属地与运营商</th>
                <th className="py-3 px-4 text-right">伪装抓取次数</th>
                <th className="py-3 px-4">最后活跃时间</th>
                <th className="py-3 px-5 text-right">处置操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {data.fake_ips.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-gmuted">
                    当前时段未发现伪造搜索引擎 UA 的假蜘蛛请求
                  </td>
                </tr>
              )}
              {data.fake_ips.map((f) => (
                <tr key={f.ip} className="hover:bg-gsurface/60">
                  <td className="py-3 px-5 font-mono font-semibold text-gtext">{f.ip}</td>
                  <td className="py-3 px-4">
                    <span className="px-2 py-0.5 rounded-full bg-gyellow-tint text-[#B06000] font-medium">
                      冒充 {f.claimed_name}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-gmuted">
                    {[f.country, f.province, f.isp].filter(Boolean).join(' · ') || '未知'}
                  </td>
                  <td className="py-3 px-4 text-right font-semibold text-gred">{formatNumber(f.requests)}</td>
                  <td className="py-3 px-4 text-gmuted">{formatUnixTime(f.last_seen)}</td>
                  <td className="py-3 px-5 text-right space-x-2 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onJumpLogs({ ip: f.ip })}
                      className="text-gblue hover:underline font-medium"
                    >
                      查日志
                    </button>
                    {f.is_blocked ? (
                      <span className="px-2.5 py-0.5 rounded-full bg-gred-tint text-gred font-medium">已封禁</span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onBlockIP(f.ip)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-gred/40 text-gred hover:bg-gred hover:text-white transition font-medium"
                      >
                        <ShieldBan className="w-3 h-3" />
                        拉黑假蜘蛛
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
  );
};

const SummaryCard: React.FC<{ label: string; val: string; sub: string; accent?: string }> = ({
  label,
  val,
  sub,
  accent = 'text-gtext',
}) => (
  <div className="g-card p-5">
    <div className="text-xs text-gmuted">{label}</div>
    <div className={`text-2xl font-semibold mt-1.5 tabular-nums ${accent}`}>{val}</div>
    <div className="text-xs text-gmuted mt-1.5">{sub}</div>
  </div>
);

const EmptyHint: React.FC<{ text: string }> = ({ text }) => (
  <div className="h-[250px] flex items-center justify-center text-xs text-gmuted">{text}</div>
);

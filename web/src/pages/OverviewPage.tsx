import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import { motion } from 'framer-motion';
import {
  Sparkles,
  Radar,
  Plus,
  ArrowUpRight,
  ArrowDownRight,
  Bot,
  AlertTriangle,
  Zap,
  Globe,
  ShieldAlert,
  Cpu,
  HardDrive,
  Activity,
} from 'lucide-react';
import {
  apiFetch,
  buildTimeQuery,
  calcDeltaPct,
  formatBytes,
  formatNumber,
  GOOGLE_PALETTE,
  TimeRangeState,
} from '../api';
import { EChartBox } from '../components/EChartBox';
import { AnimatedNumber, MotionCard } from '../components/MotionPrimitives';

type MetricTab = 'pv' | 'uv' | 'requests' | 'bytes_sent' | 'avg_latency_ms';

export const OverviewPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  sitesCount: number;
  onNavigate: (page: string) => void;
  onReloadSites: () => void;
  notify: (msg: string, isErr?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, sitesCount, onNavigate, onReloadSites, notify }) => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [metric, setMetric] = useState<MetricTab>('pv');
  const [comparePrev, setComparePrev] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [scanning, setScanning] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    const q = `${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}&compare=${comparePrev}`;
    apiFetch(`/api/v1/overview?${q}`)
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err) => {
        if (!cancelled) notify(err.message, true);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [siteId, timeRange, comparePrev, refreshTick]);

  const handleScanNginx = async () => {
    setScanning(true);
    try {
      const res = await apiFetch<{ scanned: number; added: number }>('/api/v1/sites/scan', {
        method: 'POST',
        body: '{}',
      });
      notify(`扫描完成：识别到 ${res.scanned} 个站点，新增接入 ${res.added} 个站点`);
      onReloadSites();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanning(false);
    }
  };

  const handleSeedDemo = async () => {
    setSeeding(true);
    try {
      await apiFetch('/api/v1/demo/seed', { method: 'POST' });
      notify('已生成示例站点、近 7 天多维访问数据及全球/中国模拟攻击飞线数据');
      onReloadSites();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSeeding(false);
    }
  };

  const metricMeta: Record<MetricTab, { label: string }> = {
    pv: { label: '页面浏览量 (PV)' },
    uv: { label: '独立访客数 (UV)' },
    requests: { label: '总请求数' },
    bytes_sent: { label: '响应流量' },
    avg_latency_ms: { label: '平均响应耗时 (ms)' },
  };

  const trendOption = useMemo<EChartsOption>(() => {
    const trend = data?.trend || [];
    const prevTrend = data?.prev_trend || [];
    const xLabels = trend.map((p: any) => p.time_bucket);
    const curSeries = trend.map((p: any) =>
      metric === 'avg_latency_ms' ? Number((p[metric] || 0).toFixed(2)) : p[metric] || 0
    );
    const prevSeries = prevTrend.map((p: any) =>
      metric === 'avg_latency_ms' ? Number((p[metric] || 0).toFixed(2)) : p[metric] || 0
    );

    const series: any[] = [
      {
        name: `当前周期 · ${metricMeta[metric].label}`,
        type: 'line',
        smooth: 0.28,
        symbol: 'circle',
        symbolSize: 6,
        showSymbol: xLabels.length <= 31,
        lineStyle: { width: 2.5, color: '#1A73E8' },
        itemStyle: { color: '#1A73E8' },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(26, 115, 232, 0.16)' },
              { offset: 1, color: 'rgba(26, 115, 232, 0.00)' },
            ],
          },
        },
        data: curSeries,
      },
    ];

    if (comparePrev && prevSeries.length > 0) {
      series.push({
        name: '上一周期对比',
        type: 'line',
        smooth: 0.28,
        symbol: 'none',
        lineStyle: { width: 1.8, type: 'dashed', color: '#9AA0A6' },
        itemStyle: { color: '#9AA0A6' },
        data: prevSeries.slice(0, xLabels.length),
      });
    }

    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#FFFFFF',
        borderColor: '#DADCE0',
        borderWidth: 1,
        textStyle: { color: '#202124', fontSize: 12 },
        formatter: (params: any[]) => {
          if (!params?.length) return '';
          let html = `<div style="font-weight:600;margin-bottom:6px;">${params[0].axisValue}</div>`;
          for (const item of params) {
            const val =
              metric === 'bytes_sent'
                ? formatBytes(item.value)
                : metric === 'avg_latency_ms'
                ? `${item.value} ms`
                : formatNumber(item.value);
            html += `<div style="display:flex;justify-content:space-between;gap:18px;margin:3px 0;">
              <span>${item.marker} ${item.seriesName}</span>
              <strong style="font-variant-numeric:tabular-nums;">${val}</strong>
            </div>`;
          }
          return html;
        },
      },
      legend: { bottom: 0, textStyle: { color: '#5F6368', fontSize: 12 } },
      grid: { top: 18, left: 16, right: 18, bottom: 34, containLabel: true },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: xLabels,
        axisLine: { lineStyle: { color: '#E8EAED' } },
        axisLabel: { color: '#5F6368', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#F1F3F4' } },
        axisLabel: {
          color: '#5F6368',
          fontSize: 11,
          formatter: (v: number) => (metric === 'bytes_sent' ? formatBytes(v) : formatNumber(v)),
        },
      },
      series,
    };
  }, [data, metric, comparePrev]);

  const statusOption = useMemo<EChartsOption>(() => {
    const sb = data?.status_breakdown || {};
    const items = [
      { name: '2xx 正常', value: sb['2xx'] || 0, itemStyle: { color: '#34A853' } },
      { name: '3xx 重定向', value: sb['3xx'] || 0, itemStyle: { color: '#1A73E8' } },
      { name: '4xx 客户端错误', value: sb['4xx'] || 0, itemStyle: { color: '#FBBC04' } },
      { name: '5xx 服务端错误', value: sb['5xx'] || 0, itemStyle: { color: '#EA4335' } },
    ];
    return {
      tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { color: '#5F6368', fontSize: 12 } },
      series: [
        {
          type: 'pie',
          radius: ['52%', '74%'],
          center: ['50%', '43%'],
          avoidLabelOverlap: true,
          label: { show: false },
          data: items,
        },
      ],
    };
  }, [data]);

  const kpiCards = [
    {
      key: 'pv' as MetricTab,
      title: '页面浏览量 (PV)',
      num: data?.pv || 0,
      delta: calcDeltaPct(data?.pv || 0, data?.prev_pv || 0),
    },
    {
      key: 'uv' as MetricTab,
      title: '独立访客 (UV)',
      num: data?.uv || 0,
      delta: calcDeltaPct(data?.uv || 0, data?.prev_uv || 0),
    },
    {
      key: 'requests' as MetricTab,
      title: '独立 IP / 总请求',
      num: data?.ip_count || 0,
      sub: `请求 ${formatNumber(data?.requests || 0)}`,
      delta: calcDeltaPct(data?.ip_count || 0, data?.prev_ip_count || 0),
    },
    {
      key: 'bytes_sent' as MetricTab,
      title: '累计响应流量',
      num: data?.bytes_sent || 0,
      isBytes: true,
      delta: calcDeltaPct(data?.bytes_sent || 0, data?.prev_bytes_sent || 0),
    },
  ];

  return (
    <div className="space-y-5">
      {sitesCount === 0 && (
        <MotionCard
          index={0}
          className="p-6 border-gblue/30 bg-gradient-to-r from-gblue-tint/50 via-white to-white flex flex-wrap items-center justify-between gap-4"
        >
          <div className="space-y-1 max-w-2xl">
            <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-gblue">
              <Radar className="w-4 h-4" />
              <span>欢迎使用 Trace 网站监控与安全态势面板（零侵入模式）</span>
            </div>
            <h2 className="text-base font-semibold text-gtext">当前尚未接入监控网站，请选择接入方式</h2>
            <p className="text-xs text-gmuted leading-relaxed">
              支持一键只读扫描服务器现有 Nginx 站点配置、手动填写日志路径，或生成包含全球/中国攻击飞线的体验数据立即预览。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button onClick={handleScanNginx} disabled={scanning} className="g-btn-primary">
              <Radar className="w-4 h-4" />
              {scanning ? '扫描中...' : '扫描本机 Nginx 站点'}
            </button>
            <button onClick={() => onNavigate('sites')} className="g-btn-secondary">
              <Plus className="w-4 h-4" />
              手动添加网站
            </button>
            <button onClick={handleSeedDemo} disabled={seeding} className="g-btn-secondary !border-gblue/40 !text-gblue">
              <Sparkles className="w-4 h-4" />
              {seeding ? '生成中...' : '生成体验数据'}
            </button>
          </div>
        </MotionCard>
      )}

      {/* Host CPU / Memory / Load / Disk Real-time Telemetry Strip (Feature D) */}
      {data?.host_metrics && (
        <div className="g-card px-5 py-3.5 grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs tabular-nums">
          <HostBarItem
            icon={<Cpu className="w-3.5 h-3.5 text-gblue" />}
            label="宿主机 CPU 使用率"
            valText={`${(data.host_metrics.cpu_percent || 0).toFixed(1)}%`}
            pct={data.host_metrics.cpu_percent || 0}
          />
          <HostBarItem
            icon={<Activity className="w-3.5 h-3.5 text-ggreen" />}
            label="宿主机物理内存"
            valText={`${(data.host_metrics.mem_percent || 0).toFixed(1)}% (${formatNumber(data.host_metrics.mem_used_mb || 0)} / ${formatNumber(data.host_metrics.mem_total_mb || 0)} MB)`}
            pct={data.host_metrics.mem_percent || 0}
          />
          <HostBarItem
            icon={<Zap className="w-3.5 h-3.5 text-gyellow" />}
            label="系统平均负载 (Load 1/5/15m)"
            valText={`${(data.host_metrics.load1 || 0).toFixed(2)} / ${(data.host_metrics.load5 || 0).toFixed(2)} / ${(data.host_metrics.load15 || 0).toFixed(2)}`}
            pct={Math.min(100, (data.host_metrics.load1 || 0) * 25)}
          />
          <HostBarItem
            icon={<HardDrive className="w-3.5 h-3.5 text-gblue" />}
            label="数据盘空间占用率"
            valText={`${(data.host_metrics.disk_used_pct || 0).toFixed(1)}%`}
            pct={data.host_metrics.disk_used_pct || 0}
          />
        </div>
      )}

      {/* GA4 Selectable Primary KPI Strip + Trend Card */}
      <MotionCard index={1} className="overflow-hidden">
        <div className="grid grid-cols-2 lg:grid-cols-4 border-b border-gdivider">
          {kpiCards.map((c) => {
            const active = metric === c.key;
            return (
              <button
                key={c.key}
                onClick={() => setMetric(c.key)}
                className={`text-left p-5 border-r last:border-r-0 border-gdivider transition-colors relative ${
                  active ? 'bg-gblue-tint/25' : 'hover:bg-gsurface/70'
                }`}
              >
                {active && (
                  <motion.span
                    layoutId="overview-kpi-indicator"
                    transition={{ type: 'spring', stiffness: 460, damping: 34 }}
                    className="absolute top-0 left-0 right-0 h-[3px] bg-gblue"
                  />
                )}
                <div className="text-xs font-medium text-gmuted">{c.title}</div>
                <div className="text-2xl font-semibold text-gtext mt-1.5 tabular-nums">
                  <AnimatedNumber
                    value={c.num}
                    formatter={c.isBytes ? (v) => formatBytes(v) : undefined}
                  />
                </div>
                <div className="mt-2 flex items-center justify-between gap-2 text-xs">
                  <span
                    className={`inline-flex items-center gap-0.5 font-medium tabular-nums ${
                      c.delta.neutral ? 'text-gmuted' : c.delta.up ? 'text-ggreen' : 'text-gred'
                    }`}
                  >
                    {!c.delta.neutral &&
                      (c.delta.up ? (
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      ) : (
                        <ArrowDownRight className="w-3.5 h-3.5" />
                      ))}
                    {c.delta.text}
                  </span>
                  {c.sub && <span className="text-gmuted tabular-nums">{c.sub}</span>}
                </div>
              </button>
            );
          })}
        </div>

        {/* Secondary Live Telemetry Bar */}
        <div className="px-6 py-3 bg-gsurface/60 border-b border-gdivider flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex flex-wrap items-center gap-6">
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-ggreen animate-pulse" />
              <span className="text-gmuted">实时速率:</span>
              <strong className="text-gtext tabular-nums">{(data?.realtime_qps || 0).toFixed(1)} QPS</strong>
              <span className="text-gmuted">·</span>
              <strong className="text-gtext tabular-nums">{formatBytes(data?.realtime_bps || 0)}/s</strong>
            </div>
            <button
              onClick={() => setMetric('avg_latency_ms')}
              className={`flex items-center gap-1.5 hover:text-gblue transition ${
                metric === 'avg_latency_ms' ? 'text-gblue font-semibold' : 'text-gmuted'
              }`}
            >
              <Zap className="w-3.5 h-3.5 text-gyellow" />
              <span>平均耗时:</span>
              <strong className="text-gtext tabular-nums">{(data?.avg_latency_ms || 0).toFixed(1)} ms</strong>
            </button>
            <button onClick={() => onNavigate('spiders')} className="flex items-center gap-1.5 text-gmuted hover:text-gblue transition">
              <Bot className="w-3.5 h-3.5 text-gblue" />
              <span>蜘蛛抓取:</span>
              <strong className="text-gtext tabular-nums">{formatNumber(data?.spider_requests || 0)}</strong>
            </button>
            <button onClick={() => onNavigate('errors')} className="flex items-center gap-1.5 text-gmuted hover:text-gred transition">
              <AlertTriangle className="w-3.5 h-3.5 text-gred" />
              <span>4xx / 5xx 异常:</span>
              <strong className="text-gtext tabular-nums">
                {formatNumber(data?.error_4xx || 0)} / <span className="text-gred">{formatNumber(data?.error_5xx || 0)}</span>
              </strong>
            </button>
            <button
              onClick={() => onNavigate('security')}
              className="flex items-center gap-1.5 text-gblue font-medium hover:underline"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-gred" />
              <span>查看 CC/DDoS 飞线态势图 →</span>
            </button>
          </div>

          <label className="inline-flex items-center gap-2 cursor-pointer text-gmuted select-none">
            <input
              type="checkbox"
              checked={comparePrev}
              onChange={(e) => setComparePrev(e.target.checked)}
              className="rounded border-gborder text-gblue focus:ring-gblue"
            />
            <span>对比上一周期趋势</span>
          </label>
        </div>

        <div className="p-5">
          {loading && !data ? (
            <div className="h-[300px] flex items-center justify-center text-sm text-gmuted">正在加载趋势报表...</div>
          ) : (
            <EChartBox option={trendOption} height={310} />
          )}
        </div>
      </MotionCard>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <MotionCard index={2} className="p-5">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-sm font-semibold text-gtext">HTTP 响应状态码分布</h3>
            <button onClick={() => onNavigate('errors')} className="text-xs text-gblue hover:underline">
              异常诊断
            </button>
          </div>
          <EChartBox option={statusOption} height={240} />
        </MotionCard>

        <GeoRankCard index={3} title="国内省份访问 Top 排行" items={data?.top_provinces || []} onMore={() => onNavigate('ips')} />
        <GeoRankCard index={4} title="全球国家 / 地区来源分布" items={data?.top_countries || []} onMore={() => onNavigate('ips')} />
      </div>
    </div>
  );
};

const GeoRankCard: React.FC<{ index: number; title: string; items: any[]; onMore: () => void }> = ({
  index,
  title,
  items,
  onMore,
}) => {
  const maxReq = items[0]?.requests || 1;
  return (
    <MotionCard index={index} className="p-5 flex flex-col">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-1.5">
          <Globe className="w-4 h-4 text-gblue" />
          <h3 className="text-sm font-semibold text-gtext">{title}</h3>
        </div>
        <button onClick={onMore} className="text-xs text-gblue hover:underline">
          查看全部
        </button>
      </div>
      {items.length === 0 ? (
        <div className="flex-1 flex items-center justify-center text-xs text-gmuted py-12">暂无地域统计数据</div>
      ) : (
        <div className="space-y-2.5 flex-1">
          {items.slice(0, 7).map((item: any, idx: number) => (
            <div key={item.name} className="text-xs">
              <div className="flex items-center justify-between mb-1">
                <span className="text-gtext font-medium">
                  <span className="text-gmuted mr-2 tabular-nums">{idx + 1}.</span>
                  {item.name}
                </span>
                <span className="text-gmuted tabular-nums">
                  {formatNumber(item.requests)} 次 ({item.percentage?.toFixed(1)}%)
                </span>
              </div>
              <div className="h-1.5 bg-gsurface rounded-full overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${Math.max(3, (item.requests / maxReq) * 100)}%` }}
                  transition={{ duration: 0.45, ease: [0.2, 0, 0, 1] }}
                  className="h-full rounded-full"
                  style={{ backgroundColor: GOOGLE_PALETTE[idx % GOOGLE_PALETTE.length] }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </MotionCard>
  );
};

const HostBarItem: React.FC<{
  icon: React.ReactNode;
  label: string;
  valText: string;
  pct: number;
}> = ({ icon, label, valText, pct }) => {
  const clamped = Math.max(0, Math.min(100, pct || 0));
  const barColor = clamped >= 85 ? 'bg-gred' : clamped >= 65 ? 'bg-gyellow' : 'bg-gblue';
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-gmuted">
          {icon}
          <span>{label}</span>
        </span>
        <span className="font-semibold text-gtext">{valText}</span>
      </div>
      <div className="h-1.5 bg-gsurface rounded-full overflow-hidden">
        <div className={`h-full rounded-full transition-all duration-300 ${barColor}`} style={{ width: `${Math.max(2, clamped)}%` }} />
      </div>
    </div>
  );
};

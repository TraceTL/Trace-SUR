import React, { useEffect, useMemo, useState } from 'react';
import * as echarts from 'echarts';
import {
  ShieldAlert,
  Radar,
  Flame,
  ShieldBan,
  Activity,
  Cpu,
  Globe2,
  Zap,
  Sparkles,
} from 'lucide-react';
import chinaGeo from '../maps/china.json';
import worldGeo from '../maps/world.json';
import {
  CHINA_PROVINCE_COORDS,
  WORLD_COUNTRY_MAP,
  resolveOriginCoord,
  resolveTargetCoord,
} from '../maps/geoCoords';
import {
  apiFetch,
  buildTimeQuery,
  formatNumber,
  formatUnixTime,
  GOOGLE_PALETTE,
  TimeRangeState,
} from '../api';
import { EChartBox } from '../components/EChartBox';
import { AnimatedNumber, MotionCard, SlidingTabs } from '../components/MotionPrimitives';

let mapsRegistered = false;
function ensureMapsRegistered() {
  if (mapsRegistered) return;
  echarts.registerMap('china', chinaGeo as any);
  echarts.registerMap('world', worldGeo as any);
  mapsRegistered = true;
}

export const SecurityPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onBlockIP: (ip: string) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onBlockIP, notify }) => {
  ensureMapsRegistered();

  const [mapMode, setMapMode] = useState<'world' | 'china'>('world');
  const [posture, setPosture] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [catFilter, setCatFilter] = useState('all');
  const [drilling, setDrilling] = useState(false);

  const loadAll = () => {
    const q = `${buildTimeQuery(timeRange)}&site_id=${encodeURIComponent(siteId)}`;
    apiFetch(`/api/v1/security/posture?${q}`)
      .then(setPosture)
      .catch((e) => notify(e.message, true));

    apiFetch(`/api/v1/security/events?${q}&category=${catFilter}&page=1&page_size=50`)
      .then((res) => {
        setEvents(res.items || []);
        setEventsTotal(res.total || 0);
      })
      .catch(() => {});
  };

  useEffect(() => {
    loadAll();
  }, [siteId, timeRange, catFilter, refreshTick]);

  const handleDrill = async () => {
    setDrilling(true);
    try {
      const res = await apiFetch<{ injected_vectors: number }>('/api/v1/security/drill', {
        method: 'POST',
      });
      notify(`已注入 ${res.injected_vectors} 组全球与中国多维模拟攻击（含 CC、SQLi、RCE、LFI、SSH 爆破），飞线已点亮`);
      loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setDrilling(false);
    }
  };

  const mapOption = useMemo<echarts.EChartsOption>(() => {
    const defended = posture?.defended_region || '北京';
    const targetCoord = resolveTargetCoord(defended);
    const chinaList: any[] = posture?.china_provinces || [];
    const worldList: any[] = posture?.world_countries || [];
    const flyVectors: any[] = posture?.flylines || [];

    const choroplethData =
      mapMode === 'china'
        ? chinaList.map((p) => ({ name: p.name, value: p.requests }))
        : worldList.map((c) => ({
            name: WORLD_COUNTRY_MAP[c.name]?.en || c.name,
            rawLabel: c.name,
            value: c.requests,
          }));

    const maxHeat = Math.max(10, ...choroplethData.map((d) => d.value || 0));

    const linesData: any[] = [];
    const scatterData: any[] = [];

    for (const fv of flyVectors) {
      const srcCoord = resolveOriginCoord(mapMode, fv.country, fv.province);
      if (!srcCoord) continue;
      // Skip zero-length self arc
      if (Math.abs(srcCoord[0] - targetCoord[0]) < 0.05 && Math.abs(srcCoord[1] - targetCoord[1]) < 0.05) {
        continue;
      }
      const originLabel =
        fv.country === '中国' ? `${fv.province || '中国'} (${fv.source_ip})` : `${fv.country} (${fv.source_ip})`;

      linesData.push({
        fromName: originLabel,
        toName: `防护节点 · ${defended}`,
        coords: [srcCoord, targetCoord],
        value: fv.hits,
        attackLabel: fv.attack_label,
      });

      scatterData.push({
        name: originLabel,
        value: [srcCoord[0], srcCoord[1], fv.hits],
        attackLabel: fv.attack_label,
      });
    }

    return {
      tooltip: {
        trigger: 'item',
        backgroundColor: '#FFFFFF',
        borderColor: '#DADCE0',
        textStyle: { color: '#202124', fontSize: 12 },
        formatter: (params: any) => {
          if (params.seriesType === 'lines') {
            return `<div style="font-weight:600;color:#D93025;">⚡ ${params.data.attackLabel}</div>
              <div style="margin-top:4px;font-size:12px;">${params.data.fromName} → ${params.data.toName}</div>
              <div style="color:#5F6368;font-size:11px;margin-top:2px;">累计攻击载荷: <strong>${formatNumber(params.data.value)}</strong> 次</div>`;
          }
          if (params.seriesType === 'effectScatter') {
            if (Array.isArray(params.value) && params.value[2] === -1) {
              return `<div style="font-weight:600;color:#1A73E8;">🛡️ ${params.name}</div>`;
            }
            return `<div style="font-weight:600;">🎯 ${params.name}</div>
              <div style="color:#D93025;font-size:12px;margin-top:2px;">${params.data.attackLabel || '高频威胁源'} · ${formatNumber(params.value?.[2] || 0)} 次</div>`;
          }
          const val = params.value || 0;
          const displayName = params.data?.rawLabel || params.name;
          return `<div style="font-weight:600;">${displayName}</div>
            <div style="color:#5F6368;margin-top:2px;">检测到攻击次数: <strong>${formatNumber(val)}</strong></div>`;
        },
      },
      visualMap: {
        min: 0,
        max: maxHeat,
        left: 16,
        bottom: 12,
        orient: 'horizontal',
        itemWidth: 10,
        itemHeight: 90,
        text: ['高危密集', '低'],
        textStyle: { color: '#5F6368', fontSize: 11 },
        inRange: {
          color: ['#F1F3F4', '#D2E3FC', '#FAD2CF', '#EA4335'],
        },
        seriesIndex: 0,
      },
      geo: {
        map: mapMode,
        roam: true,
        zoom: mapMode === 'china' ? 1.18 : 1.12,
        label: { show: false },
        itemStyle: {
          areaColor: '#F3F5F7',
          borderColor: '#CFD4DA',
          borderWidth: 0.75,
        },
        emphasis: {
          label: { show: true, color: '#202124', fontSize: 11 },
          itemStyle: { areaColor: '#E8F0FE' },
        },
      },
      series: [
        {
          name: '攻击区域热力',
          type: 'map',
          geoIndex: 0,
          data: choroplethData,
        },
        {
          name: '实时攻击飞线',
          type: 'lines',
          coordinateSystem: 'geo',
          zlevel: 2,
          effect: {
            show: true,
            period: 3.2,
            trailLength: 0.38,
            color: '#D93025',
            symbol: 'arrow',
            symbolSize: 5,
          },
          lineStyle: {
            color: '#EA4335',
            width: 1.4,
            opacity: 0.55,
            curveness: 0.24,
          },
          data: linesData,
        },
        {
          name: '攻击源脉冲',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 3,
          rippleEffect: {
            brushType: 'stroke',
            scale: 3.6,
            period: 3.4,
          },
          symbolSize: (val: number[]) => Math.min(16, Math.max(7, Math.log10((val?.[2] || 1) + 1) * 5.5)),
          itemStyle: {
            color: '#EA4335',
            shadowBlur: 6,
            shadowColor: 'rgba(234,67,53,0.45)',
          },
          data: scatterData,
        },
        {
          name: '本机防护中心',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 4,
          rippleEffect: {
            brushType: 'stroke',
            scale: 4.2,
            period: 2.8,
          },
          symbolSize: 12,
          itemStyle: {
            color: '#1A73E8',
            shadowBlur: 8,
            shadowColor: 'rgba(26,115,232,0.5)',
          },
          data: [
            {
              name: `受保护服务器 (${defended})`,
              value: [targetCoord[0], targetCoord[1], -1],
            },
          ],
        },
      ],
    };
  }, [posture, mapMode]);

  const netTrendOption = useMemo<echarts.EChartsOption>(() => {
    const pts = posture?.network?.recent_net_points || [];
    return {
      tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#DADCE0' },
      legend: { bottom: 0, textStyle: { color: '#5F6368', fontSize: 11 } },
      grid: { top: 14, left: 12, right: 14, bottom: 30, containLabel: true },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: pts.map((p: any) => p.time),
        axisLine: { lineStyle: { color: '#E8EAED' } },
        axisLabel: { color: '#5F6368', fontSize: 10 },
      },
      yAxis: [
        {
          type: 'value',
          name: 'Mbps',
          nameTextStyle: { color: '#5F6368', fontSize: 10 },
          splitLine: { lineStyle: { color: '#F1F3F4' } },
          axisLabel: { color: '#5F6368', fontSize: 10 },
        },
        {
          type: 'value',
          name: '连接/峰值',
          nameTextStyle: { color: '#5F6368', fontSize: 10 },
          splitLine: { show: false },
          axisLabel: { color: '#5F6368', fontSize: 10 },
        },
      ],
      series: [
        {
          name: '入站带宽 (Mbps)',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 2, color: '#1A73E8' },
          data: pts.map((p: any) => Number((p.rx_mbps || 0).toFixed(2))),
        },
        {
          name: '出站带宽 (Mbps)',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 2, color: '#34A853' },
          data: pts.map((p: any) => Number((p.tx_mbps || 0).toFixed(2))),
        },
        {
          name: 'SYN 半连接 / 单IP突发',
          type: 'line',
          yAxisIndex: 1,
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 1.8, type: 'dashed', color: '#EA4335' },
          data: pts.map((p: any) => Math.max(p.syn_recv || 0, p.cc_peak_ip || 0)),
        },
      ],
    };
  }, [posture]);

  const net = posture?.network || {};
  const underAttack = net.under_cc_attack || net.under_syn_flood;
  const rankRegions = mapMode === 'china' ? posture?.china_provinces || [] : posture?.world_countries || [];
  const maxRank = rankRegions[0]?.requests || 1;

  const sevBadge = (sev: string) => {
    if (sev === 'critical') return 'bg-gred-tint text-gred';
    if (sev === 'high') return 'bg-gyellow-tint text-[#B06000]';
    return 'bg-gblue-tint text-gblue';
  };

  return (
    <div className="space-y-5">
      {/* Real-time L3/L4 + L7 Security Status Banner */}
      <MotionCard index={0} className="p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div
            className={`w-11 h-11 rounded-2xl flex items-center justify-center ${
              underAttack ? 'bg-gred-tint text-gred animate-pulse' : 'bg-ggreen-tint text-ggreen'
            }`}
          >
            {underAttack ? <Flame className="w-6 h-6" /> : <Radar className="w-6 h-6" />}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-semibold text-gtext">
                {underAttack ? '⚠️ 正在遭受实时流量洪泛冲击' : '全栈 CC / DDoS 与主动威胁雷达运行正常'}
              </h2>
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                  posture?.policy?.auto_mitigate ? 'bg-gblue-tint text-gblue' : 'bg-gray-100 text-gmuted'
                }`}
              >
                {posture?.policy?.auto_mitigate ? '自动防火墙联防已开启' : '仅监测告警模式'}
              </span>
            </div>
            <p className="text-xs text-gmuted mt-0.5">
              实时监测 7 层 HTTP CC 突发、SQL注入/XSS/RCE/目录穿越载荷、宿主机网卡吞吐与 TCP SYN_RECV 半连接队列
            </p>
          </div>
        </div>

        <button onClick={handleDrill} disabled={drilling} className="g-btn-secondary !border-gblue/40 !text-gblue">
          <Sparkles className="w-4 h-4" />
          {drilling ? '注入演练中...' : '模拟攻击演练（点亮全球/中国飞线）'}
        </button>
      </MotionCard>

      {/* 6 Security & Network Layer KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        <SecKPI label="累计拦截/捕获攻击" val={posture?.total_hits || 0} accent="text-gred" />
        <SecKPI label="独立攻击源 IP 数" val={posture?.unique_ips || 0} accent="text-gtext" />
        <SecKPI label="自动封禁处置次数" val={posture?.auto_banned || 0} accent="text-gblue" />
        <div className="g-card p-4">
          <div className="text-[11px] text-gmuted flex items-center gap-1">
            <Activity className="w-3.5 h-3.5 text-gblue" />
            网卡实时入/出带宽
          </div>
          <div className="text-lg font-semibold text-gtext mt-1.5 tabular-nums">
            {(net.rx_mbps || 0).toFixed(2)} / {(net.tx_mbps || 0).toFixed(2)} <span className="text-xs font-normal text-gmuted">Mbps</span>
          </div>
          <div className="text-[11px] text-gmuted mt-1 tabular-nums">包速率: {formatNumber(net.rx_pps || 0)} PPS</div>
        </div>
        <div className="g-card p-4">
          <div className="text-[11px] text-gmuted flex items-center gap-1">
            <Cpu className="w-3.5 h-3.5 text-gyellow" />
            SYN_RECV 半连接数
          </div>
          <div className={`text-lg font-semibold mt-1.5 tabular-nums ${net.under_syn_flood ? 'text-gred' : 'text-gtext'}`}>
            {formatNumber(net.syn_recv_count || 0)}
          </div>
          <div className="text-[11px] text-gmuted mt-1 tabular-nums">
            活跃连接: {formatNumber(net.established_count || 0)}
          </div>
        </div>
        <div className="g-card p-4">
          <div className="text-[11px] text-gmuted flex items-center gap-1">
            <Zap className="w-3.5 h-3.5 text-ggreen" />
            应用层实时 QPS
          </div>
          <div className="text-lg font-semibold text-gtext mt-1.5 tabular-nums">
            {(posture?.realtime_qps || 0).toFixed(1)} <span className="text-xs font-normal text-gmuted">req/s</span>
          </div>
          <div className="text-[11px] text-gmuted mt-1">超阈值 CC 源: {net.active_cc_hosts || 0} 个</div>
        </div>
      </div>

      {/* Main Attack Geo Flyline Map + Right Region & Category Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <MotionCard index={2} className="p-5 lg:col-span-8 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
            <div className="flex items-center gap-2">
              <Globe2 className="w-4 h-4 text-gblue" />
              <h3 className="text-sm font-semibold text-gtext">
                实时攻击来源地区分布与轨迹飞线图（离线矢量引擎）
              </h3>
            </div>
            <SlidingTabs
              layoutId="attack-map-view-tabs"
              size="xs"
              value={mapMode}
              onChange={setMapMode}
              options={[
                { key: 'world', label: '🌍 全球世界态势图' },
                { key: 'china', label: '🇨🇳 中国省级态势图' },
              ]}
            />
          </div>

          <EChartBox option={mapOption} height={410} />
        </MotionCard>

        <div className="lg:col-span-4 space-y-5 flex flex-col">
          {/* Top Attack Origins */}
          <MotionCard index={3} className="p-5 flex-1">
            <h3 className="text-sm font-semibold text-gtext mb-3">
              {mapMode === 'china' ? '国内攻击来源省份 Top 榜' : '全球攻击来源国家/地区 Top 榜'}
            </h3>
            {rankRegions.length === 0 ? (
              <div className="py-12 text-center text-xs text-gmuted">
                当前时段暂无攻击记录，可点击右上角「模拟攻击演练」预览效果
              </div>
            ) : (
              <div className="space-y-2.5">
                {rankRegions.slice(0, 7).map((r: any, idx: number) => (
                  <div key={r.name} className="text-xs tabular-nums">
                    <div className="flex justify-between mb-1">
                      <span className="font-medium text-gtext">
                        {idx + 1}. {r.name}
                      </span>
                      <span className="text-gmuted">
                        <strong className="text-gred">{formatNumber(r.requests)}</strong> 次 ({r.ip_count} IP)
                      </span>
                    </div>
                    <div className="h-1.5 bg-gsurface rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.max(5, (r.requests / maxRank) * 100)}%`,
                          backgroundColor: idx === 0 ? '#EA4335' : GOOGLE_PALETTE[idx % GOOGLE_PALETTE.length],
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </MotionCard>

          {/* L3/L4 Bandwidth & SYN_RECV Live Curve */}
          <MotionCard index={4} className="p-5">
            <h3 className="text-sm font-semibold text-gtext mb-2">宿主机网络层吞吐与半连接实时曲线</h3>
            <EChartBox option={netTrendOption} height={175} />
          </MotionCard>
        </div>
      </div>

      {/* Real-time Security Threat Audit Log Table */}
      <MotionCard index={5} className="overflow-hidden">
        <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-gred" />
            <h3 className="text-sm font-semibold text-gtext">
              威胁检测与自动处置审计流水（共 {formatNumber(eventsTotal)} 起安全事件）
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            {[
              { k: 'all', l: '全部威胁' },
              { k: 'cc_flood', l: 'CC 洪泛' },
              { k: 'ddos_net', l: 'SYN DDoS' },
              { k: 'rce', l: 'RCE 命令执行' },
              { k: 'sqli', l: 'SQL 注入' },
              { k: 'lfi', l: '目录穿越' },
              { k: 'xss', l: 'XSS 跨站' },
              { k: 'scanner', l: '恶意扫描器' },
              { k: 'ssh_brute', l: 'SSH 爆破' },
            ].map((item) => (
              <button
                key={item.k}
                onClick={() => setCatFilter(item.k)}
                className={`g-chip border ${
                  catFilter === item.k
                    ? 'bg-gblue-tint border-gblue text-gblue'
                    : 'bg-white border-gborder text-gmuted hover:bg-gsurface'
                }`}
              >
                {item.l}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-4">时间</th>
                <th className="py-3 px-3">风险等级 / 攻击类型</th>
                <th className="py-3 px-3">攻击源 IP 与归属地</th>
                <th className="py-3 px-3">受攻站点与目标</th>
                <th className="py-3 px-3">命中攻击载荷 / 突发详情</th>
                <th className="py-3 px-3 text-right">攻击次数</th>
                <th className="py-3 px-4 text-right">联动处置</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-14 text-center text-gmuted">
                    所选时段未捕获到匹配的安全攻击事件
                  </td>
                </tr>
              )}
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-gsurface/60 transition">
                  <td className="py-3 px-4 text-gmuted whitespace-nowrap">{formatUnixTime(ev.timestamp)}</td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold mr-1.5 ${sevBadge(ev.severity)}`}>
                      {ev.severity.toUpperCase()}
                    </span>
                    <span className="font-medium text-gtext">{ev.attack_label}</span>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="font-mono font-semibold text-gtext">{ev.source_ip}</div>
                    <div className="text-[11px] text-gmuted">
                      {[ev.country, ev.province, ev.isp].filter(Boolean).join(' · ')}
                    </div>
                  </td>
                  <td className="py-3 px-3 max-w-[220px]">
                    <div className="font-medium text-gtext truncate">{ev.site_name}</div>
                    <div className="font-mono text-[11px] text-gmuted truncate" title={ev.target_uri}>
                      {ev.method} {ev.target_uri}
                    </div>
                  </td>
                  <td className="py-3 px-3 max-w-sm">
                    <code className="text-[11px] font-mono bg-gsurface px-2 py-1 rounded block truncate" title={ev.payload_snippet}>
                      {ev.payload_snippet}
                    </code>
                  </td>
                  <td className="py-3 px-3 text-right font-semibold text-gred">{formatNumber(ev.hit_count)}</td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    {ev.auto_banned ? (
                      <span className="px-2.5 py-1 rounded-full bg-gred-tint text-gred font-medium text-[11px]">
                        已自动封禁
                      </span>
                    ) : (
                      <button
                        onClick={() => onBlockIP(ev.source_ip)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-gred/40 text-gred hover:bg-gred hover:text-white transition font-medium"
                      >
                        <ShieldBan className="w-3 h-3" />
                        手动封禁
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </MotionCard>
    </div>
  );
};

const SecKPI: React.FC<{ label: string; val: number; accent: string }> = ({ label, val, accent }) => (
  <div className="g-card p-4">
    <div className="text-[11px] text-gmuted">{label}</div>
    <div className={`text-xl font-bold mt-1.5 tabular-nums ${accent}`}>
      <AnimatedNumber value={val} />
    </div>
    <div className="text-[11px] text-gmuted mt-1">周期内实时累计</div>
  </div>
);

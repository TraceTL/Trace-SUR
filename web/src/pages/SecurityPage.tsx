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
  FileSearch,
  ShieldCheck,
  Sliders,
  CloudDownload,
  FolderSearch,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  CheckCircle2,
  AlertOctagon,
} from 'lucide-react';
import chinaGeo from '../maps/china.json';
import worldGeo from '../maps/world.json';
import {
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
import { CustomRulesPanel, WhitelistPanel } from '../components/DefenseRulesAndWhitelist';

let mapsRegistered = false;
function ensureMapsRegistered() {
  if (mapsRegistered) return;
  echarts.registerMap('china', chinaGeo as any);
  echarts.registerMap('world', worldGeo as any);
  mapsRegistered = true;
}

type SecuritySubView = 'posture' | 'vulns' | 'rules' | 'whitelist';

export const SecurityPage: React.FC<{
  siteId: string;
  timeRange: TimeRangeState;
  refreshTick: number;
  onBlockIP: (ip: string) => void;
  onInspectEvent: (eventId: number) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ siteId, timeRange, refreshTick, onBlockIP, onInspectEvent, notify }) => {
  ensureMapsRegistered();

  const [subView, setSubView] = useState<SecuritySubView>('posture');
  const [mapMode, setMapMode] = useState<'world' | 'china'>('world');
  const [posture, setPosture] = useState<any>(null);
  const [events, setEvents] = useState<any[]>([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [catFilter, setCatFilter] = useState('all');
  const [webshells, setWebshells] = useState<any[]>([]);
  const [webshellDirs, setWebshellDirs] = useState<string[]>(['/www/wwwroot']);
  const [scanningWS, setScanningWS] = useState(false);
  const [syncingRules, setSyncingRules] = useState(false);
  const [togglingEmerg, setTogglingEmerg] = useState(false);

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

    apiFetch<{ items: any[]; dirs?: string[] }>('/api/v1/security/webshells')
      .then((res) => {
        setWebshells(res.items || []);
        if (res.dirs && res.dirs.length > 0) setWebshellDirs(res.dirs);
      })
      .catch(() => {});
  };

  const handleToggleWartime = async () => {
    setTogglingEmerg(true);
    try {
      const curMode = posture?.policy?.emergency_mode || 'auto';
      const nextMode = curMode === 'forced_on' ? 'auto' : 'forced_on';
      await apiFetch('/api/v1/security/emergency', {
        method: 'POST',
        body: JSON.stringify({ emergency_mode: nextMode }),
      });
      notify(nextMode === 'forced_on' ? '⚡ 已强制开启「战时严防模式」：CC 突发阈值收紧 50%，WAF 1 次即封' : '🛡️ 已退出强制战时模式，恢复平时/战时全自动切换');
      loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setTogglingEmerg(false);
    }
  };

  const handleTogglePauseBans = async () => {
    setTogglingEmerg(true);
    try {
      const paused = !!posture?.policy?.emergency_pause_all_bans;
      await apiFetch('/api/v1/security/emergency', {
        method: 'POST',
        body: JSON.stringify({ emergency_pause_all_bans: !paused }),
      });
      notify(!paused ? '🛑 已触发紧急熔断：全部自动封禁已立即暂停（仅记录告警）' : '✅ 已解除紧急熔断，自动防火墙拦截恢复正常');
      loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setTogglingEmerg(false);
    }
  };

  const handleSyncCloudRules = async () => {
    setSyncingRules(true);
    try {
      const res = await apiFetch<{ status: any; warning?: string }>('/api/v1/security/cloud-rules/sync', {
        method: 'POST',
        body: '{}',
      });
      if (res.warning) {
        notify(`云端镜像暂不可达，已继续使用本地基线库 (${res.status?.version || ''})`, true);
      } else {
        notify(
          `同步成功：Nuclei ${res.status?.nuclei_cves || 0} 条全球 CVE (${res.status?.nuclei_web_rules || 0} 高精 Web 规则) + OWASP CRS ${(res.status?.crs_dict_count || 0) + (res.status?.scanner_count || 0)} 条核心字典`
        );
      }
      loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSyncingRules(false);
    }
  };

  const handleScanWebshells = async () => {
    setScanningWS(true);
    try {
      const res = await apiFetch<{ items: any[]; scanned_files: number }>('/api/v1/security/webshells/scan', {
        method: 'POST',
        body: '{}',
      });
      setWebshells(res.items || []);
      notify(`只读扫描完成：共核查 ${res.scanned_files || 0} 个脚本文件，发现 ${res.items?.length || 0} 个可疑后门`);
      loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanningWS(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [siteId, timeRange, catFilter, refreshTick]);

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
              <div style="color:#5F6368;font-size:11px;margin-top:2px;">累计真实攻击载荷: <strong>${formatNumber(params.data.value)}</strong> 次</div>`;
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
  const wartimeActive = !!posture?.under_attack_mode;
  const wartimeReason = posture?.under_attack_reason || '';
  const forcedWartime = posture?.policy?.emergency_mode === 'forced_on';
  const pauseAllBans = !!posture?.policy?.emergency_pause_all_bans;
  const cloudRules = posture?.cloud_rules || {};
  const underAttack = net.under_cc_attack || net.under_syn_flood || wartimeActive;
  const rankRegions = mapMode === 'china' ? posture?.china_provinces || [] : posture?.world_countries || [];
  const maxRank = rankRegions[0]?.requests || 1;
  const sensLevel = posture?.policy?.sensitivity_level || 'balanced';
  const sensLabel =
    sensLevel === 'relaxed' ? '宽松防误报档' : sensLevel === 'strict' ? '高敏严格档' : '平衡推荐档';

  const sevBadge = (sev: string) => {
    if (sev === 'critical') return 'bg-gred-tint text-gred';
    if (sev === 'high') return 'bg-gyellow-tint text-[#B06000]';
    return 'bg-gblue-tint text-gblue';
  };

  return (
    <div className="space-y-5">
      {/* Emergency Kill-Switch Alert Banner */}
      {pauseAllBans && (
        <div className="p-3.5 rounded-2xl bg-gyellow-tint border border-gyellow/50 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-[#8A4B00]">
            <PauseCircle className="w-4 h-4 shrink-0" />
            <span>紧急熔断保护已开启：全部自动封禁已暂停（Web / CC / GeoIP / SSH 均仅记录告警不拉黑），可随时一键恢复！</span>
          </div>
          <button
            type="button"
            disabled={togglingEmerg}
            onClick={handleTogglePauseBans}
            className="g-btn-primary !py-1 !px-3.5 !text-xs"
          >
            <PlayCircle className="w-3.5 h-3.5" />
            恢复自动封禁
          </button>
        </div>
      )}

      {/* Real-time L3/L4 + L7 Security Status Banner + Emergency Master Controls + Sub-view Switcher */}
      <MotionCard index={0} className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div
              className={`w-11 h-11 rounded-2xl flex items-center justify-center shrink-0 ${
                underAttack ? 'bg-gred-tint text-gred animate-pulse' : 'bg-ggreen-tint text-ggreen'
              }`}
            >
              {underAttack ? <Flame className="w-6 h-6" /> : <Radar className="w-6 h-6" />}
            </div>
            <div>
              <div className="flex items-center flex-wrap gap-2">
                <h2 className="text-base font-semibold text-gtext">
                  {wartimeActive ? '⚡ 战时严防模式激活中' : 'OWASP libinjection + 云端 CVE 双核防御运行中'}
                </h2>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                    wartimeActive ? 'bg-gred-tint text-gred' : 'bg-ggreen-tint text-ggreen'
                  }`}
                >
                  {wartimeActive ? '⚡ 战时严防模式' : '🛡️ 平时宽松低误报'}
                </span>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                    posture?.policy?.auto_mitigate && !pauseAllBans
                      ? 'bg-gblue-tint text-gblue'
                      : 'bg-gray-100 text-gmuted'
                  }`}
                >
                  {pauseAllBans
                    ? '自动封禁已紧急暂停'
                    : posture?.policy?.auto_mitigate
                    ? '自动防火墙联防已开启'
                    : '仅监测告警模式'}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-gsurface border border-gdivider text-gmuted text-[11px] font-medium">
                  {sensLabel}
                </span>
                {cloudRules?.version && (
                  <span className="px-2 py-0.5 rounded-full bg-gblue-tint/70 text-gblue text-[11px] font-mono">
                    {cloudRules.nuclei_cves > 0
                      ? `Nuclei ${cloudRules.nuclei_cves} CVE · CRS ${(cloudRules.crs_dict_count || 0) + (cloudRules.scanner_count || 0)}`
                      : `漏洞库 ${cloudRules.version} (${cloudRules.rule_count || 0} CVE)`}
                  </span>
                )}
              </div>
              <p className="text-xs text-gmuted mt-0.5">
                {wartimeActive && wartimeReason
                  ? `${wartimeReason} · CC 突发阈值自动收紧 50%，高危 WAF 1 次命中即拉黑`
                  : '平时采用词法 AST 引擎 + 宽松突发容忍零误封；遭遇高并发/5xx 激增/SYN 洪泛时秒级切入战时严防并自动开启内核 SYN Cookies'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={togglingEmerg}
              onClick={handleToggleWartime}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold border transition ${
                forcedWartime
                  ? 'bg-gred text-white border-gred hover:opacity-90'
                  : 'bg-white border-gred/40 text-gred hover:bg-gred-tint'
              }`}
            >
              <Flame className="w-3.5 h-3.5" />
              {forcedWartime ? '退出强制战时严防' : '⚡ 一键战时严防'}
            </button>

            <button
              type="button"
              disabled={togglingEmerg}
              onClick={handleTogglePauseBans}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold border transition ${
                pauseAllBans
                  ? 'bg-[#B06000] text-white border-[#B06000]'
                  : 'bg-white border-gborder text-gtext hover:bg-gsurface'
              }`}
            >
              {pauseAllBans ? <PlayCircle className="w-3.5 h-3.5" /> : <PauseCircle className="w-3.5 h-3.5 text-gred" />}
              {pauseAllBans ? '恢复全部自动封禁' : '🛑 紧急暂停自动封禁'}
            </button>
          </div>
        </div>

        <div className="pt-2 border-t border-gdivider flex flex-wrap items-center justify-between gap-3">
          <SlidingTabs
            layoutId="security-center-subview"
            size="xs"
            value={subView}
            onChange={setSubView}
            options={[
              {
                key: 'posture',
                label: (
                  <>
                    <Radar className="w-3.5 h-3.5" />
                    实时攻击态势与审计
                  </>
                ),
              },
              {
                key: 'vulns',
                label: (
                  <>
                    <CloudDownload className="w-3.5 h-3.5" />
                    漏洞库与后门巡检
                    {webshells.length > 0 && (
                      <span className="ml-1 px-1.5 py-0.2 rounded-full bg-gred text-white text-[10px]">
                        {webshells.length}
                      </span>
                    )}
                  </>
                ),
              },
              {
                key: 'rules',
                label: (
                  <>
                    <Sliders className="w-3.5 h-3.5" />
                    自定义防御规则
                  </>
                ),
              },
              {
                key: 'whitelist',
                label: (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5" />
                    白名单管理中心
                  </>
                ),
              },
            ]}
          />
        </div>
      </MotionCard>

      {subView === 'vulns' && (
        <div className="space-y-5">
          {/* Card 1: OWASP libinjection + Cloud CVE Rule Hot-Sync */}
          <MotionCard index={1} className="p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <CloudDownload className="w-4 h-4 text-gblue" />
                  <h3 className="text-sm font-semibold text-gtext">OWASP libinjection + Nuclei 万星漏洞库 + OWASP CRS 实时热同步</h3>
                </div>
                <p className="text-xs text-gmuted mt-0.5">
                  直连全球两大权威开源规则库：<strong>ProjectDiscovery nuclei-templates (13.5k★)</strong> 与 <strong>OWASP Core Rule Set (3.4k★)</strong>，每 12 小时经国内可达镜像自动同步最新 CVE 与敏感探测字典（绝不订阅第三方 IP 黑名单，杜绝公网误封）
                </p>
              </div>
              <button
                type="button"
                onClick={handleSyncCloudRules}
                disabled={syncingRules}
                className="g-btn-primary !text-xs"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${syncingRules ? 'animate-spin' : ''}`} />
                {syncingRules ? '正在同步全球漏洞库...' : '立即同步全球最新漏洞库 (Nuclei + CRS)'}
              </button>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5 text-xs">
              <div className="p-3.5 rounded-xl bg-gsurface border border-gdivider">
                <div className="text-gmuted">本地词法 AST 引擎 (Coraza 4.1k★)</div>
                <div className="font-semibold text-ggreen mt-1">OWASP libinjection-go v0.3.7</div>
                <div className="text-[11px] text-gmuted mt-0.5">语义指纹识别未知变体 SQLi / XSS</div>
              </div>
              <div className="p-3.5 rounded-xl bg-gsurface border border-gdivider">
                <div className="text-gmuted">ProjectDiscovery Nuclei (13.5k★)</div>
                <div className="font-mono font-semibold text-gblue mt-1">
                  {cloudRules.nuclei_cves > 0 ? `${formatNumber(cloudRules.nuclei_cves)} 条全球 CVE` : '内置基线就绪'}
                </div>
                <div className="text-[11px] text-gmuted mt-0.5">
                  生效高精 Web 规则: {cloudRules.rule_count || 25} 组 (零误报过滤)
                </div>
              </div>
              <div className="p-3.5 rounded-xl bg-gsurface border border-gdivider">
                <div className="text-gmuted">OWASP CRS 核心字典 (3.4k★)</div>
                <div className="font-semibold text-gtext mt-1">
                  {formatNumber((cloudRules.crs_dict_count || 0) + (cloudRules.scanner_count || 0))} 条官方特征
                </div>
                <div className="text-[11px] text-gmuted mt-0.5">敏感文件 / LFI / Shell RCE / 扫描器 UA</div>
              </div>
              <div className="p-3.5 rounded-xl bg-gsurface border border-gdivider">
                <div className="text-gmuted">规则库版本与同步时间</div>
                <div className="font-mono font-semibold text-gtext mt-1 truncate" title={cloudRules.version || ''}>
                  {cloudRules.version || '内置基线'}
                </div>
                <div className="text-[11px] text-gmuted mt-0.5 truncate" title={cloudRules.last_error || cloudRules.source || ''}>
                  {cloudRules.last_error ||
                    `${cloudRules.last_sync_at ? formatUnixTime(cloudRules.last_sync_at) : '就绪'} · 12h自动更新`}
                </div>
              </div>
            </div>
          </MotionCard>

          {/* Card 2: Read-Only /www/wwwroot WebShell Monitor */}
          <MotionCard index={2} className="overflow-hidden">
            <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <FolderSearch className="w-4 h-4 text-gred" />
                  <h3 className="text-sm font-semibold text-gtext">网站目录 WebShell 木马只读实时监控与巡检</h3>
                  <span className="px-2.5 py-0.5 rounded-full bg-ggreen-tint text-ggreen text-[11px] font-semibold">
                    100% 只读巡检 · 绝不擅自删文件
                  </span>
                </div>
                <p className="text-xs text-gmuted mt-0.5">
                  基于 <code className="font-mono">fsnotify</code> 实时监听 <code className="font-mono">{webshellDirs.join(', ')}</code> 新增/修改脚本（每 30 分钟全盘复查），精准捕获 PHP 一句话木马、冰蝎、哥斯拉、蚁剑、JSP/ASP 后门
                </p>
              </div>
              <button
                type="button"
                onClick={handleScanWebshells}
                disabled={scanningWS}
                className="g-btn-secondary !text-xs"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-gblue ${scanningWS ? 'animate-spin' : ''}`} />
                {scanningWS ? '正在只读扫描...' : '立即扫描 /www/wwwroot 后门'}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs tabular-nums">
                <thead className="bg-gsurface border-b border-gdivider text-gmuted">
                  <tr>
                    <th className="py-3 px-5">可疑文件路径</th>
                    <th className="py-3 px-4">命中木马特征规则</th>
                    <th className="py-3 px-4">风险等级</th>
                    <th className="py-3 px-4">可疑代码片段</th>
                    <th className="py-3 px-5 text-right">发现时间</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gdivider">
                  {webshells.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-10 text-center text-ggreen font-medium">
                        <span className="inline-flex items-center gap-1.5">
                          <CheckCircle2 className="w-4 h-4" />
                          网站目录安全洁净，未发现疑似 WebShell 后门脚本
                        </span>
                      </td>
                    </tr>
                  ) : (
                    webshells.map((ws) => (
                      <tr key={ws.id || ws.file_path} className="hover:bg-gred-tint/15">
                        <td className="py-3 px-5 font-mono font-semibold text-gred break-all">{ws.file_path}</td>
                        <td className="py-3 px-4 font-medium text-gtext">{ws.rule_name}</td>
                        <td className="py-3 px-4">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-gred-tint text-gred text-[10px] font-bold">
                            <AlertOctagon className="w-3 h-3" />
                            {String(ws.severity || 'CRITICAL').toUpperCase()}
                          </span>
                        </td>
                        <td className="py-3 px-4 max-w-md">
                          <code className="block bg-gsurface px-2 py-1 rounded font-mono text-[11px] truncate" title={ws.snippet}>
                            {ws.snippet}
                          </code>
                        </td>
                        <td className="py-3 px-5 text-right text-gmuted whitespace-nowrap">
                          {formatUnixTime(ws.detected_at)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </MotionCard>
        </div>
      )}

      {subView === 'rules' && <CustomRulesPanel refreshTick={refreshTick} notify={notify} />}

      {subView === 'whitelist' && <WhitelistPanel refreshTick={refreshTick} notify={notify} />}

      {subView === 'posture' && (
        <>
          {/* 6 Security & Network Layer KPI Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
            <SecKPI label="累计捕获真实攻击" val={posture?.total_hits || 0} accent="text-gred" />
            <SecKPI label="独立攻击源 IP 数" val={posture?.unique_ips || 0} accent="text-gtext" />
            <SecKPI label="自动封禁处置次数" val={posture?.auto_banned || 0} accent="text-gblue" />
            <div className="g-card p-4">
              <div className="text-[11px] text-gmuted flex items-center gap-1">
                <Activity className="w-3.5 h-3.5 text-gblue" />
                网卡实时入/出带宽
              </div>
              <div className="text-lg font-semibold text-gtext mt-1.5 tabular-nums">
                {(net.rx_mbps || 0).toFixed(2)} / {(net.tx_mbps || 0).toFixed(2)}{' '}
                <span className="text-xs font-normal text-gmuted">Mbps</span>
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
              <div className="text-[11px] text-gmuted mt-1">活跃异常源: {net.active_cc_hosts || 0} 个</div>
            </div>
          </div>

          {/* Main Attack Geo Flyline Map + Right Region & Category Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <MotionCard index={2} className="p-5 lg:col-span-8 flex flex-col">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                <div className="flex items-center gap-2">
                  <Globe2 className="w-4 h-4 text-gblue" />
                  <h3 className="text-sm font-semibold text-gtext">
                    实时真实攻击来源地区分布与轨迹飞线图（离线矢量引擎）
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
                    当前时段暂无真实攻击事件，所有托管站点运行安全平稳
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

          {/* Real-time Security Threat Audit Log Table (#10 Clickable Rows + Detail/Whitelist Drawer) */}
          <MotionCard index={5} className="overflow-hidden">
            <div className="p-4 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-gred" />
                  <h3 className="text-sm font-semibold text-gtext">
                    威胁检测与自动处置审计流水（共 {formatNumber(eventsTotal)} 起安全事件）
                  </h3>
                </div>
                <p className="text-[11px] text-gmuted mt-0.5">
                  点击任意一行或右侧「详情 / 加白」可查看完整载荷、关联访问日志，并支持一键加入白名单或解封
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {[
                  { k: 'all', l: '全部威胁' },
                  { k: 'cc_flood', l: 'CC 洪泛' },
                  { k: 'ddos_net', l: 'SYN DDoS' },
                  { k: 'rce', l: 'RCE 命令执行' },
                  { k: 'cve_exploit', l: '新 CVE 漏洞' },
                  { k: 'sqli', l: 'SQL 注入' },
                  { k: 'lfi', l: '目录穿越' },
                  { k: 'xss', l: 'XSS 跨站' },
                  { k: 'scanner', l: '扫描器/假蜘蛛' },
                  { k: 'geo_block', l: '地域封禁' },
                  { k: 'tamper', l: '网页篡改' },
                  { k: 'webshell', l: 'WebShell 后门' },
                  { k: 'custom_rule', l: '自定义规则' },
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
                    <th className="py-3 px-4 text-right">取证与联动处置</th>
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
                    <tr
                      key={ev.id}
                      onClick={() => onInspectEvent(ev.id)}
                      className="hover:bg-gblue-tint/25 transition cursor-pointer"
                    >
                      <td className="py-3 px-4 text-gmuted whitespace-nowrap">{formatUnixTime(ev.timestamp)}</td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold mr-1.5 ${sevBadge(ev.severity)}`}>
                          {String(ev.severity || '').toUpperCase()}
                        </span>
                        <span className="font-medium text-gtext">{ev.attack_label}</span>
                        {ev.anomaly_score > 0 && (
                          <span className="ml-1.5 text-[10px] font-mono text-gmuted">({ev.anomaly_score}分)</span>
                        )}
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
                      <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onInspectEvent(ev.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-gblue/35 text-gblue hover:bg-gblue-tint transition font-medium"
                          >
                            <FileSearch className="w-3 h-3" />
                            详情 / 加白
                          </button>
                          {ev.auto_banned ? (
                            <span className="px-2.5 py-1 rounded-full bg-gred-tint text-gred font-medium text-[11px]">
                              已自动封禁
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => onBlockIP(ev.source_ip)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full border border-gred/40 text-gred hover:bg-gred hover:text-white transition font-medium"
                            >
                              <ShieldBan className="w-3 h-3" />
                              封禁
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </MotionCard>
        </>
      )}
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

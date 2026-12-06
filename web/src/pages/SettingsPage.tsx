import React, { useEffect, useState } from 'react';
import {
  Save,
  RefreshCw,
  HardDrive,
  Mail,
  Shield,
  Sliders,
  Server,
  Trash2,
  Send,
  Copy,
  Check,
  BellRing,
  Radar,
  Layers,
  AlertTriangle,
  CheckCircle2,
  Smartphone,
  History,
  KeyRound,
} from 'lucide-react';
import { apiFetch, formatBytes, formatUnixTime } from '../api';
import { SlidingTabs } from '../components/MotionPrimitives';
import { ConfirmDiffModal, DiffItem } from '../components/Modals';
import { CustomRulesPanel, WhitelistPanel } from '../components/DefenseRulesAndWhitelist';
import { CHINA_PROVINCE_COORDS, WORLD_COUNTRY_MAP } from '../maps/geoCoords';

type SettingTab = 'filter' | 'defense' | 'baota_cdn' | 'webhook' | 'smtp' | 'security';

interface PendingConfirmAction {
  title: string;
  description?: string;
  diffs: DiffItem[];
  impacts: string[];
  confirmText?: string;
  danger?: boolean;
  execute: () => Promise<void>;
}

export const SettingsPage: React.FC<{
  onSettingsUpdated: () => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ onSettingsUpdated, notify }) => {
  const [tab, setTab] = useState<SettingTab>('filter');
  const [origSettings, setOrigSettings] = useState<any>(null);
  const [settings, setSettings] = useState<any>(null);
  const [agentToken, setAgentToken] = useState('');
  const [storageInfo, setStorageInfo] = useState<any>(null);
  const [sysInfo, setSysInfo] = useState<any>(null);
  const [baotaStatus, setBaotaStatus] = useState<any>(null);
  const [saving, setSaving] = useState(false);
  const [testingSMTP, setTestingSMTP] = useState(false);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedCDN, setCopiedCDN] = useState(false);
  const [checkingUpd, setCheckingUpd] = useState(false);
  const [applyingUpd, setApplyingUpd] = useState(false);
  const [updInfo, setUpdInfo] = useState<any>(null);
  const [updProgress, setUpdProgress] = useState<any>(null);
  const [reconnectingUpd, setReconnectingUpd] = useState(false);

  const [extText, setExtText] = useState('');
  const [statusText, setStatusText] = useState('');
  const [urlPrefixText, setUrlPrefixText] = useState('');
  const [excludeIPText, setExcludeIPText] = useState('');
  const [whitelistText, setWhitelistText] = useState('');
  const [customCDNText, setCustomCDNText] = useState('');
  const [selectedGeoRegions, setSelectedGeoRegions] = useState<string[]>([]);
  const [geoSearch, setGeoSearch] = useState('');
  const [geoPickerOpen, setGeoPickerOpen] = useState(false);
  const [tamperKeywordsText, setTamperKeywordsText] = useState('');
  const [smtpToText, setSmtpToText] = useState('');

  const [oldPassword, setOldPassword] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const [totpSetup, setTotpSetup] = useState<{ secret: string; qr_data_url: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [disable2FAPw, setDisable2FAPw] = useState('');
  const [disable2FACode, setDisable2FACode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [emergencyPerIP, setEmergencyPerIP] = useState(40);

  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirmAction | null>(null);

  const loadAll = () => {
    apiFetch('/api/v1/settings')
      .then((res) => {
        const s = res.settings;
        setOrigSettings(JSON.parse(JSON.stringify(s)));
        setSettings(s);
        setAgentToken(res.agent_token || '');
        setStorageInfo(res.storage || {});
        setNewUsername(s.admin_user || 'admin');
        const gf = s.global_filter || {};
        setExtText((gf.exclude_extensions || []).join(', '));
        setStatusText((gf.exclude_status_codes || []).join(', '));
        setUrlPrefixText((gf.exclude_url_prefixes || []).join(', '));
        setExcludeIPText((gf.exclude_ips || []).join(', '));
        setWhitelistText((s.whitelist_ips || []).join(', '));
        setCustomCDNText((s.custom_cdn_blocks || []).join(', '));
        setSelectedGeoRegions(s.security?.geo_countries || []);
        setTamperKeywordsText((s.security?.tamper_keywords || []).join(', '));
        setSmtpToText((s.smtp?.to_emails || []).join(', '));
      })
      .catch((e) => notify(e.message, true));

    apiFetch('/api/v1/system/status')
      .then(setSysInfo)
      .catch(() => {});

    apiFetch('/api/v1/baota/status')
      .then(setBaotaStatus)
      .catch(() => {});

    apiFetch<{ items: any[] }>('/api/v1/security/audit-logs?limit=50')
      .then((res) => setAuditLogs(res.items || []))
      .catch(() => {});
  };

  useEffect(() => {
    loadAll();
    apiFetch('/api/v1/system/update/progress')
      .then((p) => {
        if (p && p.running) {
          setUpdProgress(p);
          setApplyingUpd(true);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!updProgress) return;
    if (!updProgress.running && updProgress.phase !== 'restarting' && !reconnectingUpd) return;

    const oldVer = String(sysInfo?.version || '').replace(/^v/, '');
    let reconnectTicks = 0;

    const timer = setInterval(async () => {
      if (reconnectingUpd || updProgress.phase === 'restarting') {
        reconnectTicks++;
        try {
          const boot = await apiFetch<{ version?: string }>('/api/v1/public/bootstrap');
          const newVer = String(boot?.version || '').replace(/^v/, '');
          if (newVer && (newVer !== oldVer || reconnectTicks >= 5)) {
            clearInterval(timer);
            setReconnectingUpd(false);
            setApplyingUpd(false);
            setUpdProgress(null);
            setUpdInfo(null);
            notify(`🎉 Trace 已平滑升级至 v${newVer} 并重启就绪！`);
            loadAll();
            onSettingsUpdated();
          }
        } catch {
          // Server is restarting; keep waiting quietly
        }
        if (reconnectTicks > 30) {
          clearInterval(timer);
          setReconnectingUpd(false);
          setApplyingUpd(false);
          notify('服务重启时间较长，请手动刷新页面确认最新版本号');
        }
        return;
      }

      try {
        const p = await apiFetch<any>('/api/v1/system/update/progress');
        setUpdProgress(p);
        if (p.phase === 'restarting' || p.phase === 'done') {
          setReconnectingUpd(true);
        } else if (p.phase === 'error') {
          clearInterval(timer);
          setApplyingUpd(false);
          notify(p.error || '在线升级失败，请查看详情', true);
        }
      } catch {
        // Connection drop right after replacing means service is restarting!
        if ((updProgress?.percent || 0) >= 85) {
          setReconnectingUpd(true);
        }
      }
    }, 850);

    return () => clearInterval(timer);
  }, [updProgress?.phase, updProgress?.running, reconnectingUpd]);

  if (!settings) {
    return <div className="g-card p-12 text-center text-sm text-gmuted">正在加载全局配置...</div>;
  }

  // Support both English comma, Chinese full-width comma/pause/semicolon, and newlines!
  const splitList = (txt: string) =>
    txt
      .split(/[\n,，、;；]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const buildUpdatedSettings = () => ({
    ...settings,
    whitelist_ips: splitList(whitelistText),
    custom_cdn_blocks: splitList(customCDNText),
    security: {
      ...settings.security,
      geo_countries: selectedGeoRegions,
      tamper_keywords: splitList(tamperKeywordsText),
    },
    global_filter: {
      ...settings.global_filter,
      exclude_extensions: splitList(extText),
      exclude_status_codes: splitList(statusText)
        .map((s) => parseInt(s, 10))
        .filter((n) => !isNaN(n)),
      exclude_url_prefixes: splitList(urlPrefixText),
      exclude_ips: splitList(excludeIPText),
    },
    smtp: {
      ...settings.smtp,
      to_emails: splitList(smtpToText),
    },
  });

  // Compute human-readable diffs & impact summary before applying settings (#9)
  const computeDiffsAndImpacts = (next: any): { diffs: DiffItem[]; impacts: string[]; danger: boolean } => {
    const prev = origSettings || {};
    const diffs: DiffItem[] = [];
    const impacts: string[] = [];
    let danger = false;

    const boolStr = (v: any) => (v ? '开启' : '关闭');
    const sensMap: Record<string, string> = {
      relaxed: '宽松防误报档',
      balanced: '平衡推荐档',
      strict: '高敏严格档',
    };

    const pGF = prev.global_filter || {};
    const nGF = next.global_filter || {};
    if (!!pGF.monitor_enabled !== !!nGF.monitor_enabled) {
      diffs.push({ label: '全局实时日志监控', before: boolStr(pGF.monitor_enabled), after: boolStr(nGF.monitor_enabled) });
      if (!nGF.monitor_enabled) {
        danger = true;
        impacts.push('关闭全局实时监控后，所有托管站点将暂停采集新产生的访问日志与安全态势。');
      } else {
        impacts.push('开启全局实时监控后，采集器将从各站点日志文件末尾增量跟踪新请求（不回放旧日志）。');
      }
    }
    if ((pGF.retention_days || 30) !== (nGF.retention_days || 30)) {
      diffs.push({
        label: '原始日志保留天数',
        before: `${pGF.retention_days || 30} 天`,
        after: `${nGF.retention_days || 30} 天`,
      });
      impacts.push(`超出 ${nGF.retention_days} 天的按天日志分片库将在例行巡检时自动物理回收以释放磁盘。`);
    }
    if ((pGF.disk_min_free_gb ?? 5) !== (nGF.disk_min_free_gb ?? 5)) {
      diffs.push({
        label: '磁盘最低保留空闲熔断线',
        before: `${pGF.disk_min_free_gb ?? 5} GB`,
        after: `${nGF.disk_min_free_gb ?? 5} GB`,
      });
      impacts.push('当服务器剩余磁盘低于该阈值时，面板将优先清理最老的明细日志分片防止磁盘写满。');
    }
    if ((pGF.auto_refresh_sec ?? 10) !== (nGF.auto_refresh_sec ?? 10)) {
      diffs.push({
        label: '前端看板自动刷新间隔',
        before: `${pGF.auto_refresh_sec ?? 10} 秒`,
        after: `${nGF.auto_refresh_sec ?? 10} 秒`,
      });
    }
    if (!!prev.trusted_cdn !== !!next.trusted_cdn) {
      diffs.push({ label: 'CDN / 反代真实 IP 提取', before: boolStr(prev.trusted_cdn), after: boolStr(next.trusted_cdn) });
      impacts.push(
        next.trusted_cdn
          ? '仅当直连 IP 属于 Cloudflare / 内置可信 CDN / 自定义 CDN 网段时，按从右向左剥离规则提取真实访客 IP（防伪造 XFF）。'
          : '关闭后将直接使用 TCP 直连对端 IP ($remote_addr) 进行统计与防御判定。'
      );
    }
    if ((prev.custom_cdn_blocks || []).join(',') !== (next.custom_cdn_blocks || []).join(',')) {
      diffs.push({
        label: '自定义可信 CDN 网段',
        before: `${(prev.custom_cdn_blocks || []).length} 个网段`,
        after: `${(next.custom_cdn_blocks || []).length} 个网段`,
      });
      impacts.push('新增的 CDN 回源网段将被纳入可信代理剥离链，且永不会被内核防火墙误封。');
    }
    if (!!prev.baota_compat_mode !== !!next.baota_compat_mode) {
      diffs.push({
        label: '宝塔面板深度兼容模式',
        before: boolStr(prev.baota_compat_mode),
        after: boolStr(next.baota_compat_mode),
      });
      impacts.push('宝塔兼容模式会自动跳过 0.default.conf 与 phpmyadmin 内部站点，并确保防火墙仅作用于 80/443 Web 端口。');
    }

    const pSec = prev.security || {};
    const nSec = next.security || {};
    if (!!pSec.auto_mitigate !== !!nSec.auto_mitigate) {
      diffs.push({
        label: '超阈值内核防火墙自动封禁',
        before: boolStr(pSec.auto_mitigate),
        after: boolStr(nSec.auto_mitigate),
      });
      if (nSec.auto_mitigate) {
        danger = true;
        impacts.push(
          '开启自动封禁后：触发 CC 突发确认或高危 WAF 阈值的外部恶意 IP 将在宿主机 80/443 端口自动拉黑（自动豁免管理员当前 IP、白名单及 CDN 节点，绝不影响 SSH 与宝塔端口）。'
        );
      } else {
        impacts.push('关闭自动封禁后：所有攻击行为仅记录在安全态势与审计流水中，不再自动写入防火墙黑名单。');
      }
    }
    if ((pSec.sensitivity_level || 'balanced') !== (nSec.sensitivity_level || 'balanced')) {
      diffs.push({
        label: '安全检测灵敏度档位',
        before: sensMap[pSec.sensitivity_level || 'balanced'] || pSec.sensitivity_level,
        after: sensMap[nSec.sensitivity_level || 'balanced'] || nSec.sensitivity_level,
      });
      impacts.push(`检测引擎将立即切换为「${sensMap[nSec.sensitivity_level] || nSec.sensitivity_level}」判定权重与突发容忍度。`);
    }
    if ((pSec.cc_burst_capacity || 60) !== (nSec.cc_burst_capacity || 60) || (pSec.cc_sustained_qps || 12) !== (nSec.cc_sustained_qps || 12)) {
      diffs.push({
        label: 'CrowdSec 令牌桶突发容量 / 持续速率',
        before: `容量 ${pSec.cc_burst_capacity || 60} / ${pSec.cc_sustained_qps || 12} QPS`,
        after: `容量 ${nSec.cc_burst_capacity || 60} / ${nSec.cc_sustained_qps || 12} QPS`,
      });
      impacts.push('调整令牌桶参数将改变单 IP 并发打开页面时的瞬时突发容忍度与持续洪泛识别灵敏度。');
    }
    if ((pSec.waf_score_threshold || 5) !== (nSec.waf_score_threshold || 5)) {
      diffs.push({
        label: 'OWASP CRS 异常累积告警分值',
        before: `${pSec.waf_score_threshold || 5} 分`,
        after: `${nSec.waf_score_threshold || 5} 分`,
      });
      impacts.push('仅当单次请求命中的多维攻击特征总分 ≥ 该分值时才会判定为有效 Web 攻击，避免单一弱特征误报。');
    }
    if (!!pSec.enable_cms_exclusions !== !!nSec.enable_cms_exclusions) {
      diffs.push({
        label: '常见建站程序后台防误报规则',
        before: boolStr(pSec.enable_cms_exclusions),
        after: boolStr(nSec.enable_cms_exclusions),
      });
      impacts.push('该选项控制是否对 WordPress / Halo / Typecho / phpMyAdmin 后台正常富文本保存动作降低误报权重。');
    }

    if ((prev.port || 9098) !== (next.port || 9098)) {
      danger = true;
      diffs.push({ label: '面板 Web 监听端口', before: String(prev.port || 9098), after: String(next.port || 9098) });
      impacts.push(`监听端口修改保存后，需在服务器执行 systemctl restart trace-panel 重启服务并在安全组放行 ${next.port} 端口。`);
    }
    if ((prev.security_entrance || '') !== (next.security_entrance || '')) {
      danger = true;
      diffs.push({
        label: '面板安全入口路径',
        before: prev.security_entrance || '未开启',
        after: next.security_entrance || '未开启',
      });
      impacts.push('修改安全入口路径后，未携带有效会话的新浏览器必须通过新入口路径访问面板。');
    }
    if ((prev.whitelist_ips || []).join(',') !== (next.whitelist_ips || []).join(',')) {
      diffs.push({
        label: '全局防误封 IP 白名单列表',
        before: `${(prev.whitelist_ips || []).length} 项`,
        after: `${(next.whitelist_ips || []).length} 项`,
      });
      impacts.push('白名单变更将立即热同步至安全检测引擎与内核防火墙豁免集合。');
    }

    const pWh = prev.webhook || {};
    const nWh = next.webhook || {};
    if (JSON.stringify(pWh) !== JSON.stringify(nWh)) {
      diffs.push({
        label: 'Webhook 机器人实时告警配置',
        before: boolStr(pWh.enabled),
        after: boolStr(nWh.enabled),
      });
      impacts.push('告警推送渠道与触发事件开关将在保存后立即生效。');
    }

    const pSmtp = prev.smtp || {};
    const nSmtp = next.smtp || {};
    if (JSON.stringify(pSmtp) !== JSON.stringify(nSmtp)) {
      diffs.push({
        label: 'SMTP 定时邮件报表配置',
        before: pSmtp.host ? `${boolStr(pSmtp.enabled)} (${pSmtp.host})` : '未配置',
        after: nSmtp.host ? `${boolStr(nSmtp.enabled)} (${nSmtp.host})` : '未配置',
      });
      impacts.push('邮件服务器与周报/月报投递计划将按最新配置执行。');
    }

    if (diffs.length === 0) {
      diffs.push({ label: '全局运行时策略', before: '当前配置', after: '重新热加载并固化至数据库' });
    }
    if (impacts.length === 0) {
      impacts.push('变更将在保存后热更新至内存采集器与分析引擎，无需重启 Nginx，不影响现有业务网站访问。');
    }

    return { diffs, impacts, danger };
  };

  const requestSaveConfirmation = (e: React.FormEvent) => {
    e.preventDefault();
    const updated = buildUpdatedSettings();
    const gMode = updated.security?.geo_block_mode || 'off';
    if ((gMode === 'block_list' || gMode === 'allow_list') && (!updated.security?.geo_countries || updated.security.geo_countries.length === 0)) {
      notify(
        gMode === 'allow_list'
          ? '防误封拦截：开启「仅放行指定地区」模式时，必须至少点选 1 个国家或省份，否则会导致正常访客无法访问！'
          : '请至少点选 1 个需要拦截的目标国家或省份',
        true
      );
      return;
    }
    const { diffs, impacts, danger } = computeDiffsAndImpacts(updated);
    setPendingConfirm({
      title: '确认保存并应用设置变更？',
      description: '请核对以下即将修改的配置项及其对监控采集、防火墙或访问方式产生的具体影响：',
      diffs,
      impacts,
      confirmText: '确认无误，立即保存',
      danger,
      execute: async () => {
        setSaving(true);
        try {
          await apiFetch('/api/v1/settings', {
            method: 'PUT',
            body: JSON.stringify(updated),
          });
          notify('全局设置已确认保存并热加载生效');
          setPendingConfirm(null);
          loadAll();
          onSettingsUpdated();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleSyncToAllSites = () => {
    const updated = buildUpdatedSettings();
    setPendingConfirm({
      title: '确认覆盖同步过滤规则至全部网站？',
      diffs: [
        {
          label: '同步范围',
          before: '各站点独立过滤配置',
          after: '统一覆盖为当前全局过滤规则',
        },
      ],
      impacts: [
        '当前全局静态扩展名排除、状态码排除、URL 前缀排除与 POST 原文采集策略将批量应用至所有已纳管网站。',
        '各站点原有的历史统计数据不会丢失，新产生的日志将按统一规则统计。',
      ],
      confirmText: '确认保存并全量同步',
      execute: async () => {
        setSaving(true);
        try {
          await apiFetch('/api/v1/settings', {
            method: 'PUT',
            body: JSON.stringify(updated),
          });
          await apiFetch('/api/v1/sites/sync-filter', { method: 'POST' });
          notify('全局过滤规则已保存并同步至所有监控站点');
          setPendingConfirm(null);
          loadAll();
          onSettingsUpdated();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleToggleBaotaCDNRealIP = (enable: boolean) => {
    const confPath = baotaStatus?.env?.cdn_realip_conf_path || '/www/server/panel/vhost/nginx/00_trace_cdn_realip.conf';
    setPendingConfirm({
      title: enable ? '确认向宝塔 Nginx 注入 CDN 真实 IP 透传配置？' : '确认移除 Trace 生成的 CDN 真实 IP 配置？',
      diffs: [
        {
          label: '独立配置文件',
          before: enable ? '未启用' : confPath,
          after: enable ? `写入 ${confPath}` : '安全移除并重载 Nginx',
        },
      ],
      impacts: enable
        ? [
            '仅在 /www/server/panel/vhost/nginx/ 下创建独立的 00_trace_cdn_realip.conf，绝不改动您任何现有站点的 .conf 文件。',
            '自动配置 Cloudflare 官方 IPv4/IPv6 网段与您的自定义 CDN 网段 set_real_ip_from，使 Nginx 与宝塔日志直接记录真实访客 IP。',
            '内置安全保护：写入后自动执行 nginx -t 语法预检；若预检未通过将自动回滚删除该文件，确保 Nginx 100% 不会报错停机。',
          ]
        : [
            `将删除独立文件 ${confPath} 并执行 nginx -t && nginx -s reload 平滑重载。`,
            '移除后，若您的站点套有 CDN 且未在别处配置 real_ip，Nginx 访问日志将恢复记录 CDN 边缘节点 IP（但 Trace 自身仍可通过 XFF/CF 头解析真实 IP）。',
          ],
      confirmText: enable ? '确认注入并平滑重载' : '确认移除配置',
      danger: !enable,
      execute: async () => {
        setSaving(true);
        try {
          // Save custom CDN blocks first so snippet includes latest blocks
          await apiFetch('/api/v1/settings', {
            method: 'PUT',
            body: JSON.stringify(buildUpdatedSettings()),
          });
          await apiFetch('/api/v1/baota/cdn-realip', {
            method: 'POST',
            body: JSON.stringify({ enable }),
          });
          notify(enable ? '已成功启用宝塔 Nginx CDN 真实 IP 透传并完成平滑重载' : '已安全移除宝塔 CDN real_ip 独立配置');
          setPendingConfirm(null);
          loadAll();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleToggleBaotaEmergencyLimit = (enable: boolean) => {
    const confPath = baotaStatus?.env?.emergency_limit_conf_path || '/www/server/panel/vhost/nginx/00_trace_emergency_limit.conf';
    setPendingConfirm({
      title: enable ? '确认启用宝塔 Nginx 独立并发连接护盾？' : '确认移除宝塔 Nginx 并发连接护盾？',
      diffs: [
        {
          label: 'Nginx 独立并发限流文件',
          before: enable ? '未启用' : confPath,
          after: enable ? `写入 ${confPath} (单IP并发上限 ${emergencyPerIP})` : '安全移除并平滑重载 Nginx',
        },
      ],
      impacts: enable
        ? [
            '仅创建独立的 00_trace_emergency_limit.conf 文件，绝不修改任何业务站点配置。',
            `单 IP 同时并发连接上限设为 ${emergencyPerIP}，对正常浏览器访问无感知，可有效防止慢连接/CC 压垮 Nginx Worker 与 PHP-FPM。`,
            '写入后自动执行 nginx -t 语法预检；若预检失败立即自动删除回滚，保障站点 100% 稳定。',
          ]
        : [
            `将删除独立文件 ${confPath} 并执行 nginx -t && nginx -s reload 平滑恢复。`,
          ],
      confirmText: enable ? '确认写入并预检重载' : '确认移除护盾',
      danger: !enable,
      execute: async () => {
        setSaving(true);
        try {
          await apiFetch('/api/v1/baota/emergency-limit', {
            method: 'POST',
            body: JSON.stringify({ enable, per_ip_conn: emergencyPerIP }),
          });
          notify(enable ? '宝塔 Nginx 独立并发连接护盾已激活并完成平滑重载' : '已安全移除宝塔 Nginx 并发连接护盾');
          setPendingConfirm(null);
          loadAll();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleStart2FASetup = async () => {
    setTotpBusy(true);
    try {
      const res = await apiFetch<{ secret: string; qr_data_url: string }>('/api/v1/auth/2fa/setup', {
        method: 'POST',
        body: '{}',
      });
      setTotpSetup(res);
      setTotpCode('');
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleEnable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpSetup) return;
    setTotpBusy(true);
    try {
      await apiFetch('/api/v1/auth/2fa/enable', {
        method: 'POST',
        body: JSON.stringify({ secret: totpSetup.secret, code: totpCode.trim() }),
      });
      notify('手机动态口令 (2FA TOTP) 已成功绑定并开启');
      setTotpSetup(null);
      setTotpCode('');
      loadAll();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpBusy(true);
    try {
      await apiFetch('/api/v1/auth/2fa/disable', {
        method: 'POST',
        body: JSON.stringify({ password: disable2FAPw, code: disable2FACode.trim() }),
      });
      notify('已关闭 2FA 双因素认证');
      setDisable2FAPw('');
      setDisable2FACode('');
      loadAll();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setTotpBusy(false);
    }
  };

  const handlePasswordChange = (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 6) {
      notify('新密码长度至少需要 6 位', true);
      return;
    }
    setPendingConfirm({
      title: '确认修改管理员登录账号与密码？',
      diffs: [
        { label: '管理员用户名', before: settings.admin_user || 'admin', after: newUsername.trim() },
        { label: '管理员登录密码', before: '********', after: '更新为新密码' },
      ],
      impacts: [
        '修改生效后，使用旧密码的登录请求将被立即拒绝。',
        '请务必妥善牢记新密码；若遗忘可在服务器终端通过环境变量重置。',
      ],
      confirmText: '确认更新账号密码',
      danger: true,
      execute: async () => {
        setSaving(true);
        try {
          await apiFetch('/api/v1/auth/password', {
            method: 'POST',
            body: JSON.stringify({
              old_password: oldPassword,
              new_username: newUsername.trim(),
              new_password: newPassword,
            }),
          });
          notify('管理员账号密码已更新');
          setOldPassword('');
          setNewPassword('');
          setPendingConfirm(null);
          loadAll();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleCleanupShards = async () => {
    try {
      const res = await apiFetch<{ removed_shards: string[]; storage: any }>('/api/v1/storage/cleanup', {
        method: 'POST',
      });
      setStorageInfo(res.storage);
      notify(`存储自检完成，已清理 ${res.removed_shards?.length || 0} 个过期日志分片`);
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const handleClearDemo = async () => {
    setPendingConfirm({
      title: '确认清除所有演示站点数据？',
      diffs: [{ label: '演示站点数据', before: '保留中', after: '清理移除' }],
      impacts: ['仅移除标记为演示/体验用途的虚拟站点，不会删除任何真实 Nginx / 宝塔托管站点。'],
      confirmText: '确认清除',
      danger: true,
      execute: async () => {
        setSaving(true);
        try {
          const res = await apiFetch<{ removed: number }>('/api/v1/demo/clear', { method: 'DELETE' });
          notify(`已清除 ${res.removed} 个演示站点`);
          setPendingConfirm(null);
          onSettingsUpdated();
        } catch (err: any) {
          notify(err.message, true);
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleTestSMTP = async () => {
    setTestingSMTP(true);
    try {
      await apiFetch('/api/v1/settings/smtp-test', {
        method: 'POST',
        body: JSON.stringify(buildUpdatedSettings().smtp),
      });
      notify('测试邮件已成功发出，请检查收件箱');
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setTestingSMTP(false);
    }
  };

  const handleTestWebhook = async () => {
    setTestingWebhook(true);
    try {
      await apiFetch('/api/v1/settings/webhook-test', {
        method: 'POST',
        body: JSON.stringify(buildUpdatedSettings().webhook),
      });
      notify('Webhook 机器人测试通知已发送成功');
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setTestingWebhook(false);
    }
  };

  const handleCheckUpdate = async () => {
    setCheckingUpd(true);
    try {
      const info = await apiFetch('/api/v1/system/update/check');
      setUpdInfo(info);
      notify(info.has_update ? `发现新版本 ${info.latest_version}` : `当前已是最新版本 (${info.current_version})`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setCheckingUpd(false);
    }
  };

  const handleApplyUpdate = () => {
    setPendingConfirm({
      title: `确认平滑升级至 ${updInfo?.latest_version || '最新版本'}？`,
      diffs: [
        {
          label: 'Trace 核心二进制版本',
          before: updInfo?.current_version || sysInfo?.version || '2.3.2',
          after: updInfo?.latest_version || '最新发行版',
        },
      ],
      impacts: [
        '采用后台异步多线路高速下载（内置 15 秒断流自动切换防卡死）与 SHA256 强制校验，页面实时展示进度条。',
        '采用 Linux 单步 POSIX 原子替换，绝不损坏运行中程序，所有数据库、规则与设置 100% 完整保留。',
      ],
      confirmText: '确认在线升级',
      execute: async () => {
        setApplyingUpd(true);
        try {
          // Persist proxy/token tweaks if user typed them before clicking upgrade
          if ((settings?.update?.proxy || '') !== (origSettings?.update?.proxy || '') ||
              (settings?.update?.token || '') !== (origSettings?.update?.token || '')) {
            await apiFetch('/api/v1/settings', {
              method: 'PUT',
              body: JSON.stringify(buildUpdatedSettings()),
            });
          }
          const res = await apiFetch<{ message: string; progress?: any }>('/api/v1/system/update/apply', { method: 'POST' });
          setPendingConfirm(null);
          setReconnectingUpd(false);
          setUpdProgress(
            res.progress || {
              running: true,
              phase: 'checking',
              percent: 5,
              message: res.message || '正在后台启动高速升级...',
            }
          );
          notify(res.message || '已启动后台平滑升级，请关注下方实时进度');
        } catch (err: any) {
          setApplyingUpd(false);
          notify(err.message, true);
        }
      },
    });
  };

  const applySensitivityPreset = (lvl: 'relaxed' | 'balanced' | 'strict') => {
    const presets = {
      relaxed: { cc_burst_capacity: 100, cc_sustained_qps: 20, cc_threshold_reqs: 220, waf_score_threshold: 8 },
      balanced: { cc_burst_capacity: 60, cc_sustained_qps: 12, cc_threshold_reqs: 120, waf_score_threshold: 5 },
      strict: { cc_burst_capacity: 35, cc_sustained_qps: 7, cc_threshold_reqs: 75, waf_score_threshold: 4 },
    };
    setSettings({
      ...settings,
      security: {
        ...(settings.security || {}),
        sensitivity_level: lvl,
        ...presets[lvl],
      },
    });
  };

  const gf = settings.global_filter || {};
  const smtp = settings.smtp || {};
  const sec = settings.security || {};
  const wh = settings.webhook || {};
  const upd = settings.update || { repo: 'TraceTL/Trace-SUR', token: '', proxy: '' };
  const btEnv = baotaStatus?.env || {};

  const regionChoices = [...Object.keys(CHINA_PROVINCE_COORDS), '新加坡', '美国', '日本', '德国'];

  return (
    <div className="space-y-5">
      <div className="overflow-x-auto pb-1">
        <SlidingTabs
          layoutId="settings-sub-tabs"
          value={tab}
          onChange={setTab}
          options={[
            {
              key: 'filter',
              label: (
                <>
                  <Sliders className="w-3.5 h-3.5" />
                  统计过滤与防爆盘
                </>
              ),
            },
            {
              key: 'defense',
              label: (
                <>
                  <Radar className="w-3.5 h-3.5" />
                  CC/DDoS 与自定义防御规则
                </>
              ),
            },
            {
              key: 'baota_cdn',
              label: (
                <>
                  <Layers className="w-3.5 h-3.5" />
                  宝塔兼容与 CDN 真实 IP
                </>
              ),
            },
            {
              key: 'webhook',
              label: (
                <>
                  <BellRing className="w-3.5 h-3.5" />
                  Webhook 机器人告警
                </>
              ),
            },
            {
              key: 'smtp',
              label: (
                <>
                  <Mail className="w-3.5 h-3.5" />
                  周报 / 月报 SMTP 邮件
                </>
              ),
            },
            {
              key: 'security',
              label: (
                <>
                  <Shield className="w-3.5 h-3.5" />
                  面板安全、白名单与更新
                </>
              ),
            },
          ]}
        />
      </div>

      {/* TAB 1: Filter & Storage */}
      {tab === 'filter' && (
        <form onSubmit={requestSaveConfirmation} className="space-y-5 text-xs">
          <div className="g-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div className="flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-gblue" />
                <h3 className="text-sm font-semibold text-gtext">高并发分级存储状态与磁盘熔断保护</h3>
              </div>
              <div className="flex items-center gap-2">
                <button type="button" onClick={handleClearDemo} className="g-btn-secondary !py-1.5 !px-3 !text-xs">
                  <Trash2 className="w-3.5 h-3.5" />
                  清除演示站点
                </button>
                <button type="button" onClick={handleCleanupShards} className="g-btn-secondary !py-1.5 !px-3 !text-xs">
                  <RefreshCw className="w-3.5 h-3.5 text-gblue" />
                  立即执行过期分片清理
                </button>
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 bg-gsurface p-4 rounded-xl tabular-nums">
              <div>
                <div className="text-gmuted">监控数据库总占用</div>
                <div className="text-base font-semibold text-gtext mt-0.5">
                  {formatBytes(storageInfo?.panel_db_bytes || 0)}
                </div>
              </div>
              <div>
                <div className="text-gmuted">活跃按天日志分片数</div>
                <div className="text-base font-semibold text-gtext mt-0.5">{storageInfo?.shard_count || 0} 个分片</div>
              </div>
              <div>
                <div className="text-gmuted">服务器磁盘可用空间</div>
                <div className="text-base font-semibold text-ggreen mt-0.5">
                  {formatBytes(storageInfo?.disk_free_bytes || 0)} / {formatBytes(storageInfo?.disk_total_bytes || 0)}
                </div>
              </div>
              <div>
                <div className="text-gmuted">Trace 进程内存占用</div>
                <div className="text-base font-semibold text-gblue mt-0.5">
                  {sysInfo ? `${sysInfo.memory_alloc_mb.toFixed(1)} MB` : '-'}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div>
                <label className="block text-gmuted mb-1">原始明细日志保留天数</label>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={gf.retention_days || 30}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, retention_days: Number(e.target.value) } })
                  }
                  className="g-input"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">磁盘最低保留空闲 (GB) 熔断线</label>
                <input
                  type="number"
                  min={1}
                  value={gf.disk_min_free_gb ?? 5}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, disk_min_free_gb: Number(e.target.value) } })
                  }
                  className="g-input"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">Top IP / URL 榜单默认展示条数</label>
                <input
                  type="number"
                  min={20}
                  max={500}
                  value={gf.top_ranking_limit || 100}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, top_ranking_limit: Number(e.target.value) } })
                  }
                  className="g-input"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">看板自动刷新间隔 (秒，0=关闭)</label>
                <input
                  type="number"
                  min={0}
                  max={300}
                  value={gf.auto_refresh_sec ?? 10}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, auto_refresh_sec: Number(e.target.value) } })
                  }
                  className="g-input"
                />
              </div>
            </div>
          </div>

          <div className="g-card p-6 space-y-4">
            <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">
              全局统计开关、排除规则与 POST 原文采集设置
            </h3>

            <div className="flex flex-wrap gap-6">
              <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                <input
                  type="checkbox"
                  checked={!!gf.monitor_enabled}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, monitor_enabled: e.target.checked } })
                  }
                  className="rounded text-gblue"
                />
                <span>开启全局实时日志监控</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                <input
                  type="checkbox"
                  checked={!!gf.count_bot_traffic}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, count_bot_traffic: e.target.checked } })
                  }
                  className="rounded text-gblue"
                />
                <span>统计搜索引擎蜘蛛与机器访问</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                <input
                  type="checkbox"
                  checked={!!settings.trusted_cdn}
                  onChange={(e) => setSettings({ ...settings, trusted_cdn: e.target.checked })}
                  className="rounded text-gblue"
                />
                <span>开启可信 CDN 真实客户端 IP 提取（防伪造 XFF）</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                <input
                  type="checkbox"
                  checked={!!gf.skip_static_log}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, skip_static_log: e.target.checked } })
                  }
                  className="rounded text-gblue"
                />
                <span>静态后缀请求不写入原始日志明细表（日均千万级站点推荐）</span>
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-gmuted mb-1">排除静态扩展名（不计入 PV，逗号分隔）</label>
                <input value={extText} onChange={(e) => setExtText(e.target.value)} className="g-input font-mono" />
              </div>
              <div>
                <label className="block text-gmuted mb-1">排除 HTTP 响应状态码（逗号分隔）</label>
                <input
                  value={statusText}
                  onChange={(e) => setStatusText(e.target.value)}
                  placeholder="例如 444, 408"
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">排除指定 URL 路径前缀（逗号分隔）</label>
                <input
                  value={urlPrefixText}
                  onChange={(e) => setUrlPrefixText(e.target.value)}
                  placeholder="/favicon.ico, /healthz"
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">排除指定来源 IP / CIDR</label>
                <input
                  value={excludeIPText}
                  onChange={(e) => setExcludeIPText(e.target.value)}
                  placeholder="127.0.0.1, 10.0.0.0/8"
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">POST 请求原文记录范围</label>
                <select
                  value={gf.post_body_mode || '500_only'}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, post_body_mode: e.target.value } })
                  }
                  className="g-input"
                >
                  <option value="500_only">仅记录 500 服务端错误的 POST 请求原文（推荐）</option>
                  <option value="all">记录所有 POST 请求原文（深度审计/等保）</option>
                  <option value="off">关闭 POST 请求原文记录</option>
                </select>
              </div>
              <div>
                <label className="block text-gmuted mb-1">单条 POST 原文最大截断字节数 (Bytes)</label>
                <input
                  type="number"
                  value={gf.post_body_max_bytes || 16384}
                  onChange={(e) =>
                    setSettings({ ...settings, global_filter: { ...gf, post_body_max_bytes: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
            </div>

            <div className="pt-3 flex flex-wrap justify-end gap-3">
              <button type="button" onClick={handleSyncToAllSites} className="g-btn-secondary">
                <RefreshCw className="w-4 h-4 text-gblue" />
                保存并一键同步应用到所有网站
              </button>
              <button type="submit" disabled={saving} className="g-btn-primary">
                <Save className="w-4 h-4" />
                保存全局配置
              </button>
            </div>
          </div>
        </form>
      )}

      {/* TAB 2: CrowdSec + OWASP CRS Anti-False-Positive Defense + Custom Rule Builder (#3, #5) */}
      {tab === 'defense' && (
        <div className="space-y-5">
          <form onSubmit={requestSaveConfirmation} className="g-card p-6 space-y-5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div>
                <h3 className="text-sm font-semibold text-gtext">
                  CrowdSec 令牌桶 + OWASP CRS 累积评分防误判引擎策略
                </h3>
                <p className="text-gmuted mt-0.5">
                  已内置静态后缀免计入、搜索引擎真蜘蛛豁免与异常行为二次确认，彻底解决正常访客并发加载页面误判 CC 的问题
                </p>
              </div>

              {/* 3-Level Sensitivity Switch */}
              <div className="flex items-center gap-1.5 bg-gsurface p-1 rounded-full border border-gdivider">
                {[
                  { k: 'relaxed', l: '🟢 宽松防误报' },
                  { k: 'balanced', l: '🔵 平衡推荐' },
                  { k: 'strict', l: '🔴 高敏严格' },
                ].map((opt) => (
                  <button
                    type="button"
                    key={opt.k}
                    onClick={() => applySensitivityPreset(opt.k as any)}
                    className={`px-3 py-1 rounded-full text-xs font-medium transition ${
                      (sec.sensitivity_level || 'balanced') === opt.k
                        ? 'bg-white shadow-sm text-gblue font-semibold'
                        : 'text-gmuted hover:text-gtext'
                    }`}
                  >
                    {opt.l}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap gap-6">
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!sec.enable_cc_detect}
                  onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_cc_detect: e.target.checked } })}
                  className="rounded text-gblue"
                />
                <span>开启 7 层 CrowdSec 双速令牌桶 CC 检测</span>
              </label>
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!sec.enable_waf_detect}
                  onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_waf_detect: e.target.checked } })}
                  className="rounded text-gblue"
                />
                <span>开启 OWASP CRS 异常评分被动 WAF 审计</span>
              </label>
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={sec.enable_cms_exclusions !== false}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, enable_cms_exclusions: e.target.checked } })
                  }
                  className="rounded text-gblue"
                />
                <span>开启 WordPress / Halo / Typecho / phpMyAdmin 后台防误报白名单</span>
              </label>
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!sec.enable_ssh_guard}
                  onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_ssh_guard: e.target.checked } })}
                  className="rounded text-gblue"
                />
                <span>开启宿主机 SSH 暴力破解监听</span>
              </label>
              <label className="inline-flex items-center gap-2 font-semibold text-gblue cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!sec.auto_mitigate}
                  onChange={(e) => setSettings({ ...settings, security: { ...sec, auto_mitigate: e.target.checked } })}
                  className="rounded text-gblue"
                />
                <span>⚡ 超阈值自动通过内核防火墙封禁攻击源 IP（仅限 80/443 端口）</span>
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div>
                <label className="block text-gmuted mb-1">令牌桶瞬时突发容量 (Burst)</label>
                <input
                  type="number"
                  min={15}
                  value={sec.cc_burst_capacity || 60}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, cc_burst_capacity: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">令牌桶允许持续速率 (QPS/IP)</label>
                <input
                  type="number"
                  min={2}
                  step="0.5"
                  value={sec.cc_sustained_qps || 12}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, cc_sustained_qps: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">CC 统计窗 (秒) / 兜底硬阈值</label>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="number"
                    min={5}
                    max={120}
                    value={sec.cc_window_sec || 10}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, cc_window_sec: Number(e.target.value) } })
                    }
                    className="g-input font-mono"
                  />
                  <input
                    type="number"
                    min={20}
                    value={sec.cc_threshold_reqs || 120}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, cc_threshold_reqs: Number(e.target.value) } })
                    }
                    className="g-input font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-gmuted mb-1">OWASP WAF 触发告警总分阈值</label>
                <input
                  type="number"
                  min={3}
                  max={25}
                  value={sec.waf_score_threshold || 5}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, waf_score_threshold: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>

              <div>
                <label className="block text-gmuted mb-1">TCP SYN_RECV 半连接告警阈值</label>
                <input
                  type="number"
                  min={32}
                  value={sec.syn_flood_threshold || 128}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, syn_flood_threshold: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">自动封禁冷却时长 (秒，0=永久)</label>
                <input
                  type="number"
                  min={0}
                  value={sec.auto_ban_duration_sec ?? 3600}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, auto_ban_duration_sec: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">5 分钟高危 WAF 自动封禁次数</label>
                <input
                  type="number"
                  min={1}
                  value={sec.waf_auto_ban_hits || 5}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, waf_auto_ban_hits: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div>
                <label className="block text-gmuted mb-1">5 分钟 SSH 失败自动封禁次数</label>
                <input
                  type="number"
                  min={2}
                  value={sec.ssh_max_fails || 5}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, ssh_max_fails: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>

              <div>
                <label className="block text-gmuted mb-1">SSL 证书到期预警天数</label>
                <input
                  type="number"
                  min={1}
                  value={sec.ssl_warn_days || 14}
                  onChange={(e) =>
                    setSettings({ ...settings, security: { ...sec, ssl_warn_days: Number(e.target.value) } })
                  }
                  className="g-input font-mono"
                />
              </div>
              <div className="md:col-span-3">
                <label className="block text-gmuted mb-1">攻击态势图本机服务器所在坐标区域（决定飞线汇聚终点）</label>
                <select
                  value={sec.defended_region || '北京'}
                  onChange={(e) => setSettings({ ...settings, security: { ...sec, defended_region: e.target.value } })}
                  className="g-input"
                >
                  {regionChoices.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Extended v2.2 Mainstream Capabilities: GeoIP Access Control + Fake Spider + Isolated SSH + Uptime/Tamper */}
            <div className="bg-gsurface p-4 rounded-2xl border border-gdivider space-y-4">
              <div className="font-semibold text-gtext">
                进阶主动防御扩展（地域封禁 · 假蜘蛛自动拉黑 · SSH 独立限时监狱 · 暗链篡改巡检）
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-gmuted mb-1">GeoIP 地域访问控制模式</label>
                  <select
                    value={sec.geo_block_mode || 'off'}
                    onChange={(e) => setSettings({ ...settings, security: { ...sec, geo_block_mode: e.target.value } })}
                    className="g-input font-medium bg-white"
                  >
                    <option value="off">关闭地域限制（全球正常放行）</option>
                    <option value="block_overseas">🌏 一键拦截全部中国境外访问</option>
                    <option value="block_list">🚫 拦截下方点选的国家 / 省份</option>
                    <option value="allow_list">✅ 仅放行下方点选的国家 / 省份</option>
                  </select>
                </div>

                <div className="md:col-span-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                    <label className="text-gmuted">
                      可视化点选目标国家或国内省份（直接对接离线 ip2region 标准库，杜绝手打错别字失效）
                    </label>
                    {(sec.geo_block_mode === 'block_list' || sec.geo_block_mode === 'allow_list') && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setSelectedGeoRegions((prev) =>
                              Array.from(new Set([...prev, '美国', '俄罗斯', '荷兰', '德国', '乌克兰', '罗马尼亚']))
                            )
                          }
                          className="text-[11px] text-gblue hover:underline"
                        >
                          + 常用高危扫描国
                        </button>
                        {selectedGeoRegions.length > 0 && (
                          <button
                            type="button"
                            onClick={() => setSelectedGeoRegions([])}
                            className="text-[11px] text-gred hover:underline ml-2"
                          >
                            清空已选
                          </button>
                        )}
                      </div>
                    )}
                  </div>

                  {(!sec.geo_block_mode || sec.geo_block_mode === 'off' || sec.geo_block_mode === 'block_overseas') ? (
                    <div className="g-input bg-white/60 text-gmuted flex items-center">
                      {sec.geo_block_mode === 'block_overseas'
                        ? '当前已设为「一键拦截全部中国境外访问」，无需手动点选国家名单'
                        : '切换到「拦截指定国家/省份」或「仅放行指定国家/省份」后可在此点选地区'}
                    </div>
                  ) : (
                    <div className="bg-white border border-gborder rounded-xl p-2.5 space-y-2.5">
                      {/* Selected Chips */}
                      <div className="flex flex-wrap items-center gap-1.5">
                        {selectedGeoRegions.map((reg) => (
                          <span
                            key={reg}
                            className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium ${
                              sec.geo_block_mode === 'allow_list'
                                ? 'bg-ggreen-tint text-ggreen'
                                : 'bg-gred-tint text-gred'
                            }`}
                          >
                            <span>{reg}</span>
                            <button
                              type="button"
                              onClick={() => setSelectedGeoRegions((prev) => prev.filter((x) => x !== reg))}
                              className="hover:opacity-75 font-bold ml-0.5"
                            >
                              ×
                            </button>
                          </span>
                        ))}
                        <button
                          type="button"
                          onClick={() => setGeoPickerOpen((o) => !o)}
                          className="px-2.5 py-0.5 rounded-full border border-dashed border-gblue text-gblue hover:bg-gblue-tint/50 text-xs font-medium transition"
                        >
                          {geoPickerOpen ? '收起地区选择面板 ▲' : '+ 点击勾选国家 / 省份 ▼'}
                        </button>
                      </div>

                      {/* Expandable Searchable Standard Region Grid */}
                      {geoPickerOpen && (
                        <div className="border-t border-gdivider pt-2.5 space-y-2.5">
                          <input
                            value={geoSearch}
                            onChange={(e) => setGeoSearch(e.target.value)}
                            placeholder="输入拼音或汉字快速筛选国家 / 省份（如：美国、广东）..."
                            className="g-input !py-1.5"
                          />
                          <div className="max-h-48 overflow-y-auto space-y-2.5 pr-1">
                            <div>
                              <div className="text-[11px] font-semibold text-gmuted mb-1">🌏 海外国家与地区（ip2region 标准名）</div>
                              <div className="flex flex-wrap gap-1.5">
                                {Object.keys(WORLD_COUNTRY_MAP)
                                  .filter((c) => c !== '海外' && (!geoSearch.trim() || c.includes(geoSearch.trim())))
                                  .map((c) => {
                                    const active = selectedGeoRegions.includes(c);
                                    return (
                                      <button
                                        type="button"
                                        key={c}
                                        onClick={() =>
                                          setSelectedGeoRegions((prev) =>
                                            prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]
                                          )
                                        }
                                        className={`px-2 py-0.5 rounded-lg border text-[11px] transition ${
                                          active
                                            ? 'bg-gblue text-white border-gblue font-semibold'
                                            : 'bg-gsurface border-gdivider text-gtext hover:border-gblue/50'
                                        }`}
                                      >
                                        {active ? `✓ ${c}` : c}
                                      </button>
                                    );
                                  })}
                              </div>
                            </div>
                            <div>
                              <div className="text-[11px] font-semibold text-gmuted mb-1">🇨🇳 中国省级行政区（34 省/直辖市/自治区/港澳台）</div>
                              <div className="flex flex-wrap gap-1.5">
                                {Object.keys(CHINA_PROVINCE_COORDS)
                                  .filter((p) => !geoSearch.trim() || p.includes(geoSearch.trim()))
                                  .map((p) => {
                                    const active = selectedGeoRegions.includes(p);
                                    return (
                                      <button
                                        type="button"
                                        key={p}
                                        onClick={() =>
                                          setSelectedGeoRegions((prev) =>
                                            prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]
                                          )
                                        }
                                        className={`px-2 py-0.5 rounded-lg border text-[11px] transition ${
                                          active
                                            ? 'bg-gblue text-white border-gblue font-semibold'
                                            : 'bg-gsurface border-gdivider text-gtext hover:border-gblue/50'
                                        }`}
                                      >
                                        {active ? `✓ ${p}` : p}
                                      </button>
                                    );
                                  })}
                              </div>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {sec.geo_block_mode && sec.geo_block_mode !== 'off' && !sec.auto_mitigate && (
                <div className="text-[11px] text-[#B06000] bg-gyellow-tint/60 border border-gyellow/30 rounded-lg px-3 py-2">
                  💡 提示：当前上方未勾选「超阈值自动通过内核防火墙封禁」，地域命中将只记录审计告警；若需在 80/443 端口真正阻断访问，请同时勾选上方自动封禁开关。
                </div>
              )}

              <div className="flex flex-wrap gap-6 pt-1">
                <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={sec.geo_allow_spiders !== false}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, geo_allow_spiders: e.target.checked } })
                    }
                    className="rounded text-ggreen"
                  />
                  <span>地域封禁自动豁免已核验真蜘蛛（Googlebot / Bingbot 不受禁海外影响，保护 SEO）</span>
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={!!sec.auto_block_fake_spider}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, auto_block_fake_spider: e.target.checked } })
                    }
                    className="rounded text-gred"
                  />
                  <span>自动拦截冒充百度/谷歌 UA 的伪装假蜘蛛</span>
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={!!sec.enable_ssh_port_block}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, enable_ssh_port_block: e.target.checked } })
                    }
                    className="rounded text-gblue"
                  />
                  <span>启用 SSH 独立端口临时监狱（单次最长限时封禁 1 小时自动恢复，已登录面板 IP 免死）</span>
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={sec.enable_uptime_check !== false}
                    onChange={(e) =>
                      setSettings({ ...settings, security: { ...sec, enable_uptime_check: e.target.checked } })
                    }
                    className="rounded text-gblue"
                  />
                  <span>启用每 3 分钟站点主动探活与首页暗链篡改扫描</span>
                </label>
              </div>

              <div>
                <label className="block text-gmuted mb-1">首页暗链 / 敏感词篡改告警词库（逗号分隔）</label>
                <input
                  value={tamperKeywordsText}
                  onChange={(e) => setTamperKeywordsText(e.target.value)}
                  placeholder="澳门新葡京, 博彩, 六合彩, 时时彩"
                  className="g-input"
                />
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button type="submit" disabled={saving} className="g-btn-primary">
                <Save className="w-4 h-4" />
                保存内置防御引擎策略
              </button>
            </div>
          </form>

          {/* Directly Embedded Visual Custom Defense Rules Builder (#5) */}
          <CustomRulesPanel notify={notify} />
        </div>
      )}

      {/* TAB 3: Baota Compatibility & CDN Real-IP Accuracy (#4, #7) */}
      {tab === 'baota_cdn' && (
        <div className="space-y-5 text-xs">
          {settings.trusted_cdn && btEnv.direct_cdn_hits >= 20 && !btEnv.cdn_realip_active && (
            <div className="p-4 rounded-2xl bg-gyellow-tint/70 border border-gyellow/40 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-5 h-5 text-[#B06000] shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-gtext text-sm">
                    检测到您的网站套用了 CDN，但宿主机 Nginx 尚未配置 real_ip 透传（已捕获 {btEnv.direct_cdn_hits} 次 CDN 节点直连日志）
                  </div>
                  <div className="text-gmuted mt-0.5">
                    Trace 已自动保护所有已知 CDN 边缘节点永不被防火墙误封！建议开启下方「宝塔 CDN real_ip 独立配置」，让 Nginx 底层日志也直接记录真实访客 IP。
                  </div>
                </div>
              </div>
              {btEnv.detected && (
                <button
                  type="button"
                  onClick={() => handleToggleBaotaCDNRealIP(true)}
                  className="g-btn-primary shrink-0"
                >
                  一键为宝塔开启 CDN 真实 IP 透传
                </button>
              )}
            </div>
          )}

          <form onSubmit={requestSaveConfirmation} className="g-card p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div>
                <h3 className="text-sm font-semibold text-gtext">宝塔面板 (bt.cn) 零冲突共生与 CDN 真实 IP 溯源配置</h3>
                <p className="text-gmuted mt-0.5">
                  自动检测服务器宝塔环境，隔离面板端口与 SSH 端口，支持 Cloudflare / 国内外公有云 CDN 从右向左可信剥离真实访客 IP
                </p>
              </div>
              <span
                className={`px-3 py-1 rounded-full font-semibold ${
                  btEnv.detected ? 'bg-ggreen-tint text-ggreen' : 'bg-gsurface text-gmuted'
                }`}
              >
                {btEnv.detected ? `✓ 已检测到宝塔面板 (端口 ${btEnv.panel_port || '-'})` : '未检测到 /www/server/panel'}
              </span>
            </div>

            {btEnv.detected && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-gsurface p-4 rounded-xl border border-gdivider">
                <div>
                  <div className="text-gmuted">宝塔面板端口 (自动避让)</div>
                  <div className="font-mono font-semibold text-gtext mt-0.5">{btEnv.panel_port || '-'}</div>
                </div>
                <div>
                  <div className="text-gmuted">SSH 远程端口 (永不封禁)</div>
                  <div className="font-mono font-semibold text-gtext mt-0.5">{btEnv.ssh_port || 22}</div>
                </div>
                <div>
                  <div className="text-gmuted">宝塔站点配置目录</div>
                  <div className="font-mono text-gtext mt-0.5 truncate">{btEnv.vhost_dir}</div>
                </div>
                <div>
                  <div className="text-gmuted">CDN real_ip 独立文件状态</div>
                  <div className={`font-semibold mt-0.5 ${btEnv.cdn_realip_active ? 'text-ggreen' : 'text-gmuted'}`}>
                    {btEnv.cdn_realip_active ? '✓ 已激活透传' : '未注入'}
                  </div>
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-6">
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!settings.baota_compat_mode}
                  onChange={(e) => setSettings({ ...settings, baota_compat_mode: e.target.checked })}
                  className="rounded text-ggreen"
                />
                <span>启用宝塔面板深度兼容模式（自动过滤 0.default / phpmyadmin 内部站点，0 历史日志回放）</span>
              </label>

              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!settings.trusted_cdn}
                  onChange={(e) => setSettings({ ...settings, trusted_cdn: e.target.checked })}
                  className="rounded text-gblue"
                />
                <span>启用可信 CDN 右起逐跳剥离提取真实客户端 IP（防止攻击者伪造 X-Forwarded-For 绕过封禁）</span>
              </label>
            </div>

            <div>
              <label className="block text-gmuted mb-1">
                自定义补充 CDN 回源 IP / CIDR 网段（已内置 Cloudflare 全量 IPv4/IPv6 与常见云厂商网段；如有自建反代、腾讯云 EO、阿里云全站加速回源段可在此补充，逗号或换行分隔）
              </label>
              <textarea
                rows={3}
                value={customCDNText}
                onChange={(e) => setCustomCDNText(e.target.value)}
                placeholder="例如：119.29.0.0/16, 203.0.113.0/24"
                className="g-input font-mono"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              {btEnv.detected ? (
                <div className="flex items-center gap-2">
                  {btEnv.cdn_realip_active ? (
                    <button
                      type="button"
                      onClick={() => handleToggleBaotaCDNRealIP(false)}
                      className="g-btn-secondary !border-gred/40 !text-gred"
                    >
                      移除宝塔 Nginx CDN real_ip 独立配置
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleToggleBaotaCDNRealIP(true)}
                      className="g-btn-secondary !border-ggreen/40 !text-ggreen hover:!bg-ggreen-tint"
                    >
                      <CheckCircle2 className="w-4 h-4" />
                      一键向宝塔 Nginx 注入 CDN real_ip 配置 (nginx -t 安全预检)
                    </button>
                  )}
                </div>
              ) : (
                <div className="text-gmuted">非宝塔环境可复制下方配置片段放入 Nginx http 块中使用</div>
              )}

              <button type="submit" disabled={saving} className="g-btn-primary">
                <Save className="w-4 h-4" />
                保存宝塔与 CDN 配置
              </button>
            </div>
          </form>

          {baotaStatus?.snippet && (
            <div className="g-card p-6 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-gtext">
                  标准 Nginx <code className="font-mono">ngx_http_realip_module</code> 配置参考预览（独立文件零侵入）
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(baotaStatus.snippet);
                    setCopiedCDN(true);
                    setTimeout(() => setCopiedCDN(false), 1800);
                  }}
                  className="inline-flex items-center gap-1 text-gblue hover:underline"
                >
                  {copiedCDN ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCDN ? '已复制片段' : '复制配置片段'}
                </button>
              </div>
              <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 font-mono text-[11px] overflow-x-auto max-h-60">
                {baotaStatus.snippet}
              </pre>
            </div>
          )}

          {/* Baota Nginx Standalone Emergency Connection Limit Shield (v2.3.0) */}
          <div className="g-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div>
                <h3 className="text-sm font-semibold text-gtext">
                  宝塔 Nginx 独立并发连接护盾 (<code className="font-mono">00_trace_emergency_limit.conf</code>)
                </h3>
                <p className="text-gmuted mt-0.5">
                  极端 CC 洪泛/慢连接攻击下在 Nginx 入口层限制单 IP 并发连接数，保护 PHP-FPM/后端不崩溃；写入独立文件绝不碰站点配置，内置 <code className="font-mono">nginx -t</code> 预检失败秒级回滚
                </p>
              </div>
              <span
                className={`px-3 py-1 rounded-full font-semibold ${
                  btEnv.emergency_limit_active ? 'bg-ggreen-tint text-ggreen' : 'bg-gsurface text-gmuted'
                }`}
              >
                {btEnv.emergency_limit_active ? '✓ 并发护盾已激活' : '未启用'}
              </span>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span className="text-gmuted">单 IP 最大并发连接数上限:</span>
                <input
                  type="number"
                  min={15}
                  max={200}
                  value={emergencyPerIP}
                  onChange={(e) => setEmergencyPerIP(Number(e.target.value))}
                  className="g-input !w-24 font-mono !py-1.5 text-center"
                />
                <span className="text-gmuted">（推荐 40，正常浏览器约 6~12 并发，零误伤）</span>
              </div>

              {btEnv.detected ? (
                btEnv.emergency_limit_active ? (
                  <button
                    type="button"
                    onClick={() => handleToggleBaotaEmergencyLimit(false)}
                    className="g-btn-secondary !border-gred/40 !text-gred"
                  >
                    移除宝塔 Nginx 并发护盾
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleToggleBaotaEmergencyLimit(true)}
                    className="g-btn-primary"
                  >
                    <CheckCircle2 className="w-4 h-4" />
                    一键启用宝塔并发连接护盾 (nginx -t 安全预检)
                  </button>
                )
              ) : (
                <span className="text-gmuted">非宝塔环境可参考下方独立配置片段</span>
              )}
            </div>

            {baotaStatus?.emergency_limit_snippet && (
              <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 font-mono text-[11px] overflow-x-auto max-h-44">
                {baotaStatus.emergency_limit_snippet}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Webhook */}
      {tab === 'webhook' && (
        <form onSubmit={requestSaveConfirmation} className="g-card p-6 space-y-5 text-xs max-w-4xl">
          <div className="border-b border-gdivider pb-3">
            <h3 className="text-sm font-semibold text-gtext">
              多平台实时安全与故障告警机器人 (Telegram / 企业微信 / 钉钉 / 飞书)
            </h3>
            <p className="text-gmuted mt-0.5">
              支持同时配置一个或多个群机器人，内置冷却防刷屏机制，发生攻击或 5xx 故障时秒级推送
            </p>
          </div>

          <div className="flex flex-wrap gap-5">
            <label className="inline-flex items-center gap-2 font-semibold text-gblue cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.enabled}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, enabled: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>启用 Webhook 实时告警推送</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.on_cc_attack}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, on_cc_attack: e.target.checked } })}
              />
              <span>CC / DDoS 攻击告警</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.on_web_vuln}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, on_web_vuln: e.target.checked } })}
              />
              <span>高危 Web 漏洞利用告警</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.on_5xx_spike}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, on_5xx_spike: e.target.checked } })}
              />
              <span>5xx 异常激增告警</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.on_ssl_expiry}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, on_ssl_expiry: e.target.checked } })}
              />
              <span>SSL 证书临期预警</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={!!wh.on_ssh_brute}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, on_ssh_brute: e.target.checked } })}
              />
              <span>SSH 暴力破解封禁告警</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 bg-gsurface p-4 rounded-xl border border-gdivider">
            <div>
              <label className="block text-gmuted mb-1">Telegram Bot Token</label>
              <input
                value={wh.telegram_bot_token || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, telegram_bot_token: e.target.value } })}
                placeholder="123456789:AAH..."
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">Telegram Chat ID</label>
              <input
                value={wh.telegram_chat_id || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, telegram_chat_id: e.target.value } })}
                placeholder="-100123456789"
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">Telegram API 反代地址（可选）</label>
              <input
                value={wh.telegram_api_base || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, telegram_api_base: e.target.value } })}
                placeholder="默认 https://api.telegram.org"
                className="g-input font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="md:col-span-2">
              <label className="block text-gmuted mb-1">企业微信群机器人 Webhook URL</label>
              <input
                value={wh.wecom_webhook || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, wecom_webhook: e.target.value } })}
                placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..."
                className="g-input font-mono"
              />
            </div>

            <div>
              <label className="block text-gmuted mb-1">钉钉群机器人 Webhook URL</label>
              <input
                value={wh.dingtalk_webhook || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, dingtalk_webhook: e.target.value } })}
                placeholder="https://oapi.dingtalk.com/robot/send?access_token=..."
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">钉钉加签密钥 Secret（可选 SEC...）</label>
              <input
                type="password"
                value={wh.dingtalk_secret || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, dingtalk_secret: e.target.value } })}
                placeholder="SEC..."
                className="g-input font-mono"
              />
            </div>

            <div>
              <label className="block text-gmuted mb-1">飞书群机器人 Webhook URL</label>
              <input
                value={wh.feishu_webhook || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, feishu_webhook: e.target.value } })}
                placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">飞书签名校验密钥 Secret（可选）</label>
              <input
                type="password"
                value={wh.feishu_secret || ''}
                onChange={(e) => setSettings({ ...settings, webhook: { ...wh, feishu_secret: e.target.value } })}
                className="g-input font-mono"
              />
            </div>
          </div>

          <div className="pt-2 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <span className="text-gmuted">同类告警静默冷却时间 (秒):</span>
              <input
                type="number"
                min={30}
                value={wh.cooldown_sec || 300}
                onChange={(e) =>
                  setSettings({ ...settings, webhook: { ...wh, cooldown_sec: Number(e.target.value) } })
                }
                className="g-input !w-28 font-mono !py-1.5"
              />
            </div>
            <div className="flex items-center gap-2.5">
              <button type="button" onClick={handleTestWebhook} disabled={testingWebhook} className="g-btn-secondary">
                <Send className="w-4 h-4 text-gblue" />
                {testingWebhook ? '推送中...' : '发送机器人测试通知'}
              </button>
              <button type="submit" disabled={saving} className="g-btn-primary">
                <Save className="w-4 h-4" />
                保存告警配置
              </button>
            </div>
          </div>
        </form>
      )}

      {/* TAB 5: SMTP */}
      {tab === 'smtp' && (
        <form onSubmit={requestSaveConfirmation} className="g-card p-6 space-y-4 text-xs max-w-3xl">
          <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">
            定时数据周报 / 月报邮件推送配置 (SMTP)
          </h3>

          <div className="flex flex-wrap gap-6">
            <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={!!smtp.enabled}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, enabled: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>启用定时邮件报告推送</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={!!smtp.send_weekly}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, send_weekly: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>每周一自动发送上周周报</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={!!smtp.send_monthly}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, send_monthly: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>每月 1 号自动发送上月月报</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={!!smtp.use_tls}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, use_tls: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>使用 SSL / STARTTLS 加密</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2">
              <label className="block text-gmuted mb-1">SMTP 服务器地址</label>
              <input
                value={smtp.host || ''}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, host: e.target.value } })}
                placeholder="smtp.qq.com / smtp.feishu.cn / smtp.gmail.com"
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">SMTP 端口</label>
              <input
                type="number"
                value={smtp.port || 465}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, port: Number(e.target.value) } })}
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">SMTP 登录账号</label>
              <input
                value={smtp.username || ''}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, username: e.target.value } })}
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">SMTP 授权码 / 密码</label>
              <input
                type="password"
                value={smtp.password || ''}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, password: e.target.value } })}
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">发件人邮箱地址</label>
              <input
                value={smtp.from_email || ''}
                onChange={(e) => setSettings({ ...settings, smtp: { ...smtp, from_email: e.target.value } })}
                placeholder="trace@yourdomain.com"
                className="g-input font-mono"
              />
            </div>
          </div>

          <div>
            <label className="block text-gmuted mb-1">接收报表的收件人邮箱（英文逗号分隔）</label>
            <input
              value={smtpToText}
              onChange={(e) => setSmtpToText(e.target.value)}
              placeholder="ops@company.com, admin@company.com"
              className="g-input font-mono"
            />
          </div>

          <div className="pt-2 flex justify-end gap-2.5">
            <button type="button" onClick={handleTestSMTP} disabled={testingSMTP} className="g-btn-secondary">
              <Send className="w-4 h-4 text-gblue" />
              {testingSMTP ? '发送中...' : '发送测试邮件'}
            </button>
            <button type="submit" disabled={saving} className="g-btn-primary">
              <Save className="w-4 h-4" />
              保存邮件设置
            </button>
          </div>
        </form>
      )}

      {/* TAB 6: Panel Security, Whitelist Center & Self-Update */}
      {tab === 'security' && (
        <div className="space-y-5 text-xs">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <form onSubmit={requestSaveConfirmation} className="g-card p-6 space-y-4">
              <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">
                面板访问入口、监听端口与系统级 IP 豁免配置
              </h3>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-gmuted mb-1">面板监听端口（重启服务后生效）</label>
                  <input
                    type="number"
                    value={settings.port || 9098}
                    onChange={(e) => setSettings({ ...settings, port: Number(e.target.value) })}
                    className="g-input font-mono"
                  />
                </div>
                <div>
                  <label className="block text-gmuted mb-1">安全入口路径（留空则关闭安全入口）</label>
                  <input
                    value={settings.security_entrance || ''}
                    onChange={(e) => setSettings({ ...settings, security_entrance: e.target.value })}
                    placeholder="例如 /trace_admin88"
                    className="g-input font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-gmuted mb-1">
                  基础配置白名单 IP / 网段（逗号分隔，与下方「白名单管理中心」双向协同保护）
                </label>
                <textarea
                  rows={2}
                  value={whitelistText}
                  onChange={(e) => setWhitelistText(e.target.value)}
                  className="g-input font-mono"
                  placeholder="127.0.0.1, ::1"
                />
              </div>

              {/* HTTPS Encryption & 127.0.0.1 Reverse-Proxy Hardening (#5) */}
              <div className="bg-gsurface p-4 rounded-xl border border-gdivider space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-gtext">面板传输加密 (HTTPS) 与监听边界加固</span>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingConfirm({
                        title: '确认一键生成自签名证书并开启 HTTPS？',
                        diffs: [
                          { label: '面板传输协议', before: settings.enable_https ? 'HTTPS' : '明文 HTTP', after: 'ECDSA P-256 加密 HTTPS' },
                        ],
                        impacts: [
                          '将在数据目录自动生成 0600 权限的 10 年期自签名 TLS 证书，防止公网嗅探登录密码与 Cookie。',
                          '配置保存后，在服务器执行 systemctl restart trace-panel 重启服务后请改用 https:// 访问面板。',
                        ],
                        confirmText: '确认生成并启用 HTTPS',
                        execute: async () => {
                          setSaving(true);
                          try {
                            const res = await apiFetch<{ message: string }>('/api/v1/settings/tls-selfsign', {
                              method: 'POST',
                              body: '{}',
                            });
                            notify(res.message);
                            setPendingConfirm(null);
                            loadAll();
                          } catch (e: any) {
                            notify(e.message, true);
                          } finally {
                            setSaving(false);
                          }
                        },
                      });
                    }}
                    className="g-btn-secondary !py-1 !px-3 !text-[11px] !border-ggreen/40 !text-ggreen hover:!bg-ggreen-tint"
                  >
                    🔒 一键生成自签名证书开启 HTTPS
                  </button>
                </div>

                <div className="flex flex-wrap gap-5">
                  <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                    <input
                      type="checkbox"
                      checked={!!settings.enable_https}
                      onChange={(e) => setSettings({ ...settings, enable_https: e.target.checked })}
                      className="rounded text-gblue"
                    />
                    <span>启用面板原生 HTTPS 监听</span>
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                    <input
                      type="checkbox"
                      checked={!!settings.bind_local_only}
                      onChange={(e) => setSettings({ ...settings, bind_local_only: e.target.checked })}
                      className="rounded text-gblue"
                    />
                    <span>仅监听本机 127.0.0.1（推荐配合宝塔 Nginx HTTPS 反向代理使用，公网零端口暴露）</span>
                  </label>
                </div>

                {settings.enable_https && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                    <div>
                      <label className="block text-gmuted mb-1">TLS 证书路径 (.crt/.pem，可填宝塔站点证书)</label>
                      <input
                        value={settings.tls_cert_file || ''}
                        onChange={(e) => setSettings({ ...settings, tls_cert_file: e.target.value })}
                        placeholder="/www/server/panel/vhost/cert/.../fullchain.pem"
                        className="g-input font-mono bg-white"
                      />
                    </div>
                    <div>
                      <label className="block text-gmuted mb-1">TLS 私钥路径 (.key)</label>
                      <input
                        value={settings.tls_key_file || ''}
                        onChange={(e) => setSettings({ ...settings, tls_key_file: e.target.value })}
                        placeholder="/www/server/panel/vhost/cert/.../privkey.pem"
                        className="g-input font-mono bg-white"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-2 flex justify-end">
                <button type="submit" disabled={saving} className="g-btn-primary">
                  <Save className="w-4 h-4" />
                  保存安全入口与端口配置
                </button>
              </div>
            </form>

            <div className="space-y-5">
              <form onSubmit={handlePasswordChange} className="g-card p-6 space-y-3.5">
                <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">修改管理员账号与密码</h3>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-gmuted mb-1">管理员用户名</label>
                    <input value={newUsername} onChange={(e) => setNewUsername(e.target.value)} className="g-input" />
                  </div>
                  <div>
                    <label className="block text-gmuted mb-1">当前原密码</label>
                    <input
                      type="password"
                      value={oldPassword}
                      onChange={(e) => setOldPassword(e.target.value)}
                      className="g-input"
                      required
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-gmuted mb-1">新密码（至少 6 位）</label>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="g-input"
                    required
                  />
                </div>
                <div className="flex justify-end">
                  <button type="submit" className="g-btn-secondary">
                    更新账号密码
                  </button>
                </div>
              </form>

              <div className="g-card p-6 space-y-3">
                <div className="flex items-center justify-between gap-2 border-b border-gdivider pb-3">
                  <div className="flex items-center gap-2">
                    <RefreshCw className="w-4 h-4 text-gblue" />
                    <h3 className="text-sm font-semibold text-gtext">
                      GitHub 仓库一键在线平滑更新 ({upd.repo || 'TraceTL/Trace-SUR'})
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-gmuted">当前 v{sysInfo?.version || '2.3.2'}</span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-gmuted mb-1">官方发布源仓库 (已锁定 + SHA256 防篡改)</label>
                    <input
                      value="TraceTL/Trace-SUR"
                      disabled
                      className="g-input font-mono bg-gsurface text-gmuted cursor-not-allowed"
                    />
                  </div>
                  <div>
                    <label className="block text-gmuted mb-1">私有仓库 Token (公开仓库留空即可)</label>
                    <input
                      type="password"
                      value={upd.token || ''}
                      onChange={(e) => setSettings({ ...settings, update: { ...upd, token: e.target.value } })}
                      placeholder="公开仓库无需填写"
                      className="g-input font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-gmuted mb-1">自定义加速代理前缀 (可选，已内置国内多源)</label>
                    <input
                      value={upd.proxy || ''}
                      onChange={(e) => setSettings({ ...settings, update: { ...upd, proxy: e.target.value } })}
                      placeholder="留空自动启用国内高速镜像"
                      className="g-input font-mono"
                    />
                  </div>
                </div>
                {updProgress && updProgress.phase !== 'idle' && (
                  <div
                    className={`rounded-xl p-3.5 border space-y-2 ${
                      updProgress.phase === 'error'
                        ? 'bg-gred-tint/40 border-gred/40'
                        : 'bg-gblue-tint/40 border-gblue/30'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span
                        className={`font-semibold ${
                          updProgress.phase === 'error' ? 'text-gred' : 'text-gblue'
                        }`}
                      >
                        {reconnectingUpd
                          ? '🔄 服务正在平滑重启，等待新版本自动重连...'
                          : updProgress.message || '正在执行升级...'}
                      </span>
                      <span className="font-mono font-bold text-gtext shrink-0">{updProgress.percent || 0}%</span>
                    </div>
                    <div className="w-full h-2 rounded-full bg-white/80 overflow-hidden border border-gdivider">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${
                          updProgress.phase === 'error' ? 'bg-gred' : 'bg-gblue'
                        }`}
                        style={{ width: `${Math.max(4, Math.min(100, updProgress.percent || 0))}%` }}
                      />
                    </div>
                    {updProgress.phase === 'error' && (
                      <div className="flex items-center justify-between text-[11px] text-gred">
                        <span>{updProgress.error}</span>
                        <button
                          type="button"
                          onClick={() => setUpdProgress(null)}
                          className="underline font-medium ml-2 shrink-0"
                        >
                          关闭提示
                        </button>
                      </div>
                    )}
                  </div>
                )}
                {updInfo && (
                  <div className="bg-gsurface border border-gdivider rounded-xl p-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-gtext">
                        {updInfo.has_update
                          ? `发现新版本: ${updInfo.latest_version}`
                          : `已是最新版本 (${updInfo.latest_version})`}
                      </div>
                      <div className="text-[11px] text-gmuted mt-0.5">当前运行: {updInfo.current_version}</div>
                    </div>
                    {updInfo.has_update && (
                      <button
                        type="button"
                        onClick={handleApplyUpdate}
                        disabled={applyingUpd}
                        className="g-btn-primary !py-1.5 !px-3.5 !text-xs"
                      >
                        {applyingUpd ? '正在升级...' : '一键在线升级'}
                      </button>
                    )}
                  </div>
                )}
                <div className="flex items-center justify-between pt-1">
                  <span className="text-gmuted">
                    SSH 终端也可随时执行 <code className="font-mono bg-gsurface px-1.5 py-0.5 rounded">trace update</code>
                  </span>
                  <button
                    type="button"
                    onClick={handleCheckUpdate}
                    disabled={checkingUpd}
                    className="g-btn-secondary !py-1.5 !px-3.5 !text-xs"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 text-gblue ${checkingUpd ? 'animate-spin' : ''}`} />
                    {checkingUpd ? '检查中...' : '检查新版本'}
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* 2FA TOTP Two-Factor Authentication Card (v2.3.0) */}
          <div className="g-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gdivider pb-3">
              <div className="flex items-center gap-2">
                <Smartphone className="w-4 h-4 text-gblue" />
                <div>
                  <h3 className="text-sm font-semibold text-gtext">手机动态口令 (2FA TOTP) 双因素认证</h3>
                  <p className="text-gmuted mt-0.5">
                    支持 Google Authenticator / Microsoft Authenticator / 1Password；本地离线生成二维码，手机遗失可在 SSH 执行 <code className="font-mono bg-gsurface px-1 rounded">trace 2fa-off</code> 紧急关闭
                  </p>
                </div>
              </div>
              <span
                className={`px-3 py-1 rounded-full font-semibold ${
                  settings.totp_enabled ? 'bg-ggreen-tint text-ggreen' : 'bg-gsurface text-gmuted'
                }`}
              >
                {settings.totp_enabled ? '✓ 已开启 2FA 保护' : '未开启（可选加固）'}
              </span>
            </div>

            {!settings.totp_enabled ? (
              !totpSetup ? (
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="text-gmuted">开启后，登录管理面板需同时验证管理员密码与手机每 30 秒刷新的 6 位动态口令。</span>
                  <button type="button" onClick={handleStart2FASetup} disabled={totpBusy} className="g-btn-primary">
                    <KeyRound className="w-4 h-4" />
                    {totpBusy ? '正在生成密钥...' : '生成 2FA 绑定二维码'}
                  </button>
                </div>
              ) : (
                <form onSubmit={handleEnable2FA} className="flex flex-col md:flex-row items-start md:items-center gap-6 bg-gsurface p-4 rounded-xl border border-gdivider">
                  <img
                    src={totpSetup.qr_data_url}
                    alt="2FA QR Code"
                    className="w-40 h-40 rounded-xl border border-gborder bg-white p-1.5 shrink-0"
                  />
                  <div className="space-y-3 flex-1 w-full">
                    <div className="font-semibold text-gtext">步骤 1：使用手机验证器 App 扫描左侧二维码，或手动输入密钥</div>
                    <div className="font-mono bg-white border border-gborder rounded-lg px-3 py-2 text-gblue select-all break-all">
                      {totpSetup.secret}
                    </div>
                    <div className="font-semibold text-gtext">步骤 2：输入 App 中显示的 6 位动态口令完成校验</div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                        placeholder="输入 6 位数字"
                        className="g-input !w-40 font-mono text-center tracking-widest bg-white"
                        required
                      />
                      <button type="submit" disabled={totpBusy} className="g-btn-primary">
                        {totpBusy ? '校验中...' : '验证并正式开启 2FA'}
                      </button>
                      <button type="button" onClick={() => setTotpSetup(null)} className="g-btn-secondary">
                        取消
                      </button>
                    </div>
                  </div>
                </form>
              )
            ) : (
              <form onSubmit={handleDisable2FA} className="flex flex-wrap items-end gap-3 bg-gsurface p-4 rounded-xl border border-gdivider">
                <div>
                  <label className="block text-gmuted mb-1">当前管理员密码</label>
                  <input
                    type="password"
                    value={disable2FAPw}
                    onChange={(e) => setDisable2FAPw(e.target.value)}
                    className="g-input !w-48 bg-white"
                    required
                  />
                </div>
                <div>
                  <label className="block text-gmuted mb-1">当前 6 位动态口令</label>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={disable2FACode}
                    onChange={(e) => setDisable2FACode(e.target.value.replace(/\D/g, ''))}
                    placeholder="000000"
                    className="g-input !w-36 font-mono text-center bg-white"
                    required
                  />
                </div>
                <button type="submit" disabled={totpBusy} className="g-btn-secondary !border-gred/40 !text-gred">
                  {totpBusy ? '处理中...' : '关闭 2FA 双因素认证'}
                </button>
              </form>
            )}
          </div>

          {/* Interactive Whitelist Management Center (#10) */}
          <WhitelistPanel notify={notify} />

          {/* Admin Login & Operation Audit Log Table (v2.3.0) */}
          <div className="g-card overflow-hidden">
            <div className="p-5 border-b border-gdivider flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-gblue" />
                <div>
                  <h3 className="text-sm font-semibold text-gtext">管理员登录与敏感操作审计日志</h3>
                  <p className="text-gmuted mt-0.5">自动留痕记录每次面板登录（含失败尝试）、密码修改、2FA 变更、战时模式及宝塔配置修改</p>
                </div>
              </div>
              <button type="button" onClick={loadAll} className="g-btn-secondary !py-1 !px-3 !text-xs">
                <RefreshCw className="w-3.5 h-3.5 text-gblue" />
                刷新日志
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs tabular-nums">
                <thead className="bg-gsurface border-b border-gdivider text-gmuted">
                  <tr>
                    <th className="py-2.5 px-4">操作时间</th>
                    <th className="py-2.5 px-3">管理员</th>
                    <th className="py-2.5 px-3">来源 IP</th>
                    <th className="py-2.5 px-3">动作类型</th>
                    <th className="py-2.5 px-3">变更详情</th>
                    <th className="py-2.5 px-4 text-right">结果</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gdivider">
                  {auditLogs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-gmuted">
                        暂无管理员操作审计记录
                      </td>
                    </tr>
                  ) : (
                    auditLogs.map((al) => (
                      <tr key={al.id} className="hover:bg-gsurface/50">
                        <td className="py-2.5 px-4 text-gmuted whitespace-nowrap">{formatUnixTime(al.timestamp)}</td>
                        <td className="py-2.5 px-3 font-medium text-gtext">{al.username || '-'}</td>
                        <td className="py-2.5 px-3 font-mono text-gtext">{al.ip || '-'}</td>
                        <td className="py-2.5 px-3 font-mono text-gblue">{al.action}</td>
                        <td className="py-2.5 px-3 text-gtext max-w-md truncate" title={al.detail}>
                          {al.detail}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                              al.status === 'failed' ? 'bg-gred-tint text-gred' : 'bg-ggreen-tint text-ggreen'
                            }`}
                          >
                            {al.status === 'failed' ? '失败' : '成功'}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="g-card p-6 space-y-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-gblue" />
              <h3 className="text-sm font-semibold text-gtext">多服务器节点集中接入预留 (Trace Agent)</h3>
            </div>
            <p className="text-gmuted leading-relaxed">
              当前默认以单机模式独立运作；架构已内置远程节点汇总接口。未来如需将其他服务器的网站日志汇总至本面板，只需在从节点执行：
            </p>
            <div className="bg-[#202124] text-[#E8EAED] rounded-xl p-3.5 font-mono text-[11px] break-all flex items-center justify-between gap-2">
              <span>{`trace agent --server ${window.location.origin} --token ${agentToken} --node node-02`}</span>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(
                    `trace agent --server ${window.location.origin} --token ${agentToken} --node node-02`
                  );
                  setCopiedToken(true);
                  setTimeout(() => setCopiedToken(false), 1800);
                }}
                className="p-1.5 rounded hover:bg-white/10 shrink-0 text-white"
              >
                {copiedToken ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Unified Secondary Confirmation & Impact Modal (#9) */}
      <ConfirmDiffModal
        open={pendingConfirm !== null}
        title={pendingConfirm?.title || ''}
        description={pendingConfirm?.description}
        diffs={pendingConfirm?.diffs || []}
        impacts={pendingConfirm?.impacts || []}
        confirmText={pendingConfirm?.confirmText}
        danger={pendingConfirm?.danger}
        loading={saving || applyingUpd}
        onConfirm={() => pendingConfirm?.execute()}
        onClose={() => {
          if (!saving && !applyingUpd) setPendingConfirm(null);
        }}
      />
    </div>
  );
};

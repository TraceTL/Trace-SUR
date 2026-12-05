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
} from 'lucide-react';
import { apiFetch, formatBytes } from '../api';
import { SlidingTabs } from '../components/MotionPrimitives';
import { CHINA_PROVINCE_COORDS } from '../maps/geoCoords';

type SettingTab = 'filter' | 'defense' | 'webhook' | 'smtp' | 'security';

export const SettingsPage: React.FC<{
  onSettingsUpdated: () => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ onSettingsUpdated, notify }) => {
  const [tab, setTab] = useState<SettingTab>('filter');
  const [settings, setSettings] = useState<any>(null);
  const [agentToken, setAgentToken] = useState('');
  const [storageInfo, setStorageInfo] = useState<any>(null);
  const [sysInfo, setSysInfo] = useState<any>(null);
  const [saving, setSaving] = useState(false);
  const [testingSMTP, setTestingSMTP] = useState(false);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [checkingUpd, setCheckingUpd] = useState(false);
  const [applyingUpd, setApplyingUpd] = useState(false);
  const [updInfo, setUpdInfo] = useState<any>(null);

  const [extText, setExtText] = useState('');
  const [statusText, setStatusText] = useState('');
  const [urlPrefixText, setUrlPrefixText] = useState('');
  const [excludeIPText, setExcludeIPText] = useState('');
  const [whitelistText, setWhitelistText] = useState('');
  const [smtpToText, setSmtpToText] = useState('');

  const [oldPassword, setOldPassword] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const loadAll = () => {
    apiFetch('/api/v1/settings')
      .then((res) => {
        const s = res.settings;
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
        setSmtpToText((s.smtp?.to_emails || []).join(', '));
      })
      .catch((e) => notify(e.message, true));

    apiFetch('/api/v1/system/status')
      .then(setSysInfo)
      .catch(() => {});
  };

  useEffect(() => {
    loadAll();
  }, []);

  if (!settings) {
    return <div className="g-card p-12 text-center text-sm text-gmuted">正在加载全局配置...</div>;
  }

  const buildUpdatedSettings = () => ({
    ...settings,
    whitelist_ips: whitelistText.split(',').map((s) => s.trim()).filter(Boolean),
    global_filter: {
      ...settings.global_filter,
      exclude_extensions: extText.split(',').map((s) => s.trim()).filter(Boolean),
      exclude_status_codes: statusText
        .split(',')
        .map((s) => parseInt(s.trim(), 10))
        .filter((n) => !isNaN(n)),
      exclude_url_prefixes: urlPrefixText.split(',').map((s) => s.trim()).filter(Boolean),
      exclude_ips: excludeIPText.split(',').map((s) => s.trim()).filter(Boolean),
    },
    smtp: {
      ...settings.smtp,
      to_emails: smtpToText.split(',').map((s) => s.trim()).filter(Boolean),
    },
  });

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await apiFetch('/api/v1/settings', {
        method: 'PUT',
        body: JSON.stringify(buildUpdatedSettings()),
      });
      notify('全局设置已保存生效');
      loadAll();
      onSettingsUpdated();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setSaving(false);
    }
  };

  const handleSyncToAllSites = async () => {
    if (!confirm('确认保存当前全局过滤规则，并一键覆盖同步到所有监控站点吗？')) return;
    try {
      await apiFetch('/api/v1/settings', {
        method: 'PUT',
        body: JSON.stringify(buildUpdatedSettings()),
      });
      await apiFetch('/api/v1/sites/sync-filter', { method: 'POST' });
      notify('全局过滤规则已保存并同步至所有监控站点');
      onSettingsUpdated();
    } catch (err: any) {
      notify(err.message, true);
    }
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
    if (!confirm('确认一键清除所有体验/演示站点数据吗？')) return;
    try {
      const res = await apiFetch<{ removed: number }>('/api/v1/demo/clear', { method: 'DELETE' });
      notify(`已清除 ${res.removed} 个演示站点`);
      onSettingsUpdated();
    } catch (err: any) {
      notify(err.message, true);
    }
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
      await apiFetch('/api/v1/settings', { method: 'PUT', body: JSON.stringify(buildUpdatedSettings()) });
      const info = await apiFetch('/api/v1/system/update/check');
      setUpdInfo(info);
      notify(info.has_update ? `发现新版本 ${info.latest_version}` : `当前已是最新版本 (${info.current_version})`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setCheckingUpd(false);
    }
  };

  const handleApplyUpdate = async () => {
    if (!confirm(`确认将 Trace 平滑升级至 ${updInfo?.latest_version || '最新版本'} 并自动重启服务吗？（历史数据 100% 保留）`)) return;
    setApplyingUpd(true);
    try {
      const res = await apiFetch<{ message: string }>('/api/v1/system/update/apply', { method: 'POST' });
      notify(res.message || '更新成功，服务正在重启，请 5 秒后刷新页面');
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setApplyingUpd(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify({
          old_password: oldPassword,
          new_username: newUsername,
          new_password: newPassword,
        }),
      });
      notify('管理员账号密码已更新，请重新登录');
      setOldPassword('');
      setNewPassword('');
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const gf = settings.global_filter || {};
  const smtp = settings.smtp || {};
  const sec = settings.security || {};
  const wh = settings.webhook || {};
  const upd = settings.update || { repo: 'TraceTL/Trace-SUR', token: '', proxy: '' };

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
                  CC/DDoS 与主动防御策略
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
                  面板安全与多节点预留
                </>
              ),
            },
          ]}
        />
      </div>

      {tab === 'filter' && (
        <form onSubmit={handleSave} className="space-y-5 text-xs">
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
                <span>开启 CDN / 反代真实客户端 IP 提取</span>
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
                {saving ? '保存中...' : '保存全局配置'}
              </button>
            </div>
          </div>
        </form>
      )}

      {tab === 'defense' && (
        <form onSubmit={handleSave} className="g-card p-6 space-y-5 text-xs max-w-4xl">
          <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">
            全栈 CC / DDoS 监测、被动 WAF 审计与自动防火墙封禁策略
          </h3>

          <div className="flex flex-wrap gap-6">
            <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={!!sec.enable_cc_detect}
                onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_cc_detect: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>开启 7 层 CC 高频洪泛实时检测</span>
            </label>
            <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={!!sec.enable_waf_detect}
                onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_waf_detect: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>开启被动 WAF 漏洞扫描审计 (SQLi / XSS / RCE / LFI / 扫描器)</span>
            </label>
            <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={!!sec.enable_ssh_guard}
                onChange={(e) => setSettings({ ...settings, security: { ...sec, enable_ssh_guard: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>开启宿主机 SSH 登录暴力破解监听</span>
            </label>
            <label className="inline-flex items-center gap-2 font-semibold text-gblue cursor-pointer">
              <input
                type="checkbox"
                checked={!!sec.auto_mitigate}
                onChange={(e) => setSettings({ ...settings, security: { ...sec, auto_mitigate: e.target.checked } })}
                className="rounded text-gblue"
              />
              <span>⚡ 超阈值自动通过内核防火墙 (trace_drop) 封禁攻击源 IP</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-gmuted mb-1">CC 滑动统计时间窗 (秒)</label>
              <input
                type="number"
                min={5}
                max={120}
                value={sec.cc_window_sec || 10}
                onChange={(e) => setSettings({ ...settings, security: { ...sec, cc_window_sec: Number(e.target.value) } })}
                className="g-input font-mono"
              />
            </div>
            <div>
              <label className="block text-gmuted mb-1">单 IP 窗口内触发 CC 阈值 (请求次数)</label>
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
            <div>
              <label className="block text-gmuted mb-1">TCP SYN_RECV 半连接洪泛告警阈值</label>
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
              <label className="block text-gmuted mb-1">自动防御默认封禁冷却时长 (秒，0=永久)</label>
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
              <label className="block text-gmuted mb-1">5 分钟内高危 WAF 命中自动封禁次数</label>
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
              <label className="block text-gmuted mb-1">5 分钟内 SSH 密码失败自动封禁次数</label>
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
              <label className="block text-gmuted mb-1">SSL 证书到期提前预警天数</label>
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
            <div className="md:col-span-2">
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

          <div className="pt-2 flex justify-end">
            <button type="submit" disabled={saving} className="g-btn-primary">
              <Save className="w-4 h-4" />
              保存防御与态势策略
            </button>
          </div>
        </form>
      )}

      {tab === 'webhook' && (
        <form onSubmit={handleSave} className="g-card p-6 space-y-5 text-xs max-w-4xl">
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

      {tab === 'smtp' && (
        <form onSubmit={handleSave} className="g-card p-6 space-y-4 text-xs max-w-3xl">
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

      {tab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
          <form onSubmit={handleSave} className="g-card p-6 space-y-4">
            <h3 className="text-sm font-semibold text-gtext border-b border-gdivider pb-3">
              面板访问入口、监听端口与防误封白名单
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
                防火墙封禁豁免白名单 IP / CDN 网段（逗号分隔，永不被自动拉黑）
              </label>
              <textarea
                rows={3}
                value={whitelistText}
                onChange={(e) => setWhitelistText(e.target.value)}
                className="g-input font-mono"
                placeholder="127.0.0.1, ::1, 173.245.48.0/20"
              />
            </div>

            <div className="pt-2 flex justify-end">
              <button type="submit" disabled={saving} className="g-btn-primary">
                <Save className="w-4 h-4" />
                保存安全配置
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
                  <h3 className="text-sm font-semibold text-gtext">私有仓库一键在线平滑更新 ({upd.repo || 'TraceTL/Trace-SUR'})</h3>
                </div>
                <span className="text-[11px] font-mono text-gmuted">当前 v{sysInfo?.version || '2.0.0'}</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-gmuted mb-1">私有 GitHub 仓库</label>
                  <input
                    value={upd.repo || 'TraceTL/Trace-SUR'}
                    onChange={(e) => setSettings({ ...settings, update: { ...upd, repo: e.target.value } })}
                    className="g-input font-mono"
                  />
                </div>
                <div>
                  <label className="block text-gmuted mb-1">只读 GitHub Token (Contents: Read-only)</label>
                  <input
                    type="password"
                    value={upd.token || ''}
                    onChange={(e) => setSettings({ ...settings, update: { ...upd, token: e.target.value } })}
                    placeholder="github_pat_xxxx"
                    className="g-input font-mono"
                  />
                </div>
              </div>
              {updInfo && (
                <div className="bg-gsurface border border-gdivider rounded-xl p-3 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-gtext">
                      {updInfo.has_update ? `发现新版本: ${updInfo.latest_version}` : `已是最新版本 (${updInfo.latest_version})`}
                    </div>
                    <div className="text-[11px] text-gmuted mt-0.5">当前运行: {updInfo.current_version}</div>
                  </div>
                  {updInfo.has_update && (
                    <button type="button" onClick={handleApplyUpdate} disabled={applyingUpd} className="g-btn-primary !py-1.5 !px-3.5 !text-xs">
                      {applyingUpd ? '正在升级...' : '一键在线升级'}
                    </button>
                  )}
                </div>
              )}
              <div className="flex items-center justify-between pt-1">
                <span className="text-gmuted">SSH 终端也可随时执行 <code className="font-mono bg-gsurface px-1.5 py-0.5 rounded">trace update</code></span>
                <button type="button" onClick={handleCheckUpdate} disabled={checkingUpd} className="g-btn-secondary !py-1.5 !px-3.5 !text-xs">
                  <RefreshCw className={`w-3.5 h-3.5 text-gblue ${checkingUpd ? 'animate-spin' : ''}`} />
                  {checkingUpd ? '检查中...' : '检查新版本'}
                </button>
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
        </div>
      )}
    </div>
  );
};

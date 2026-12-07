import React, { useEffect, useState } from 'react';
import {
  Lock,
  RefreshCw,
  ShieldCheck,
  TerminalSquare,
  ShieldBan,
  FileSearch,
  HeartPulse,
  AlertOctagon,
  CheckCircle2,
  Save,
} from 'lucide-react';
import { apiFetch, buildTimeQuery, formatUnixTime, TimeRangeState } from '../api';
import { MotionCard } from '../components/MotionPrimitives';

export const SSLGuardPage: React.FC<{
  timeRange: TimeRangeState;
  refreshTick: number;
  onBlockIP: (ip: string) => void;
  onInspectEvent: (eventId: number) => void;
  notify: (m: string, err?: boolean) => void;
}> = ({ timeRange, refreshTick, onBlockIP, onInspectEvent, notify }) => {
  const [certs, setCerts] = useState<any[]>([]);
  const [uptimeList, setUptimeList] = useState<any[]>([]);
  const [uptimeEnabled, setUptimeEnabled] = useState<boolean | null>(null);
  const [savingUptime, setSavingUptime] = useState(false);
  const [sshSource, setSshSource] = useState<string>('');
  const [scanningSSL, setScanningSSL] = useState(false);
  const [scanningUptime, setScanningUptime] = useState(false);
  const [sshEvents, setSshEvents] = useState<any[]>([]);
  const [sshPolicy, setSshPolicy] = useState({
    enable_ssh_guard: true,
    ssh_auto_ban: true,
    ssh_tiered_ban: true,
    ssh_max_fails: 5,
  });
  const [savingSSH, setSavingSSH] = useState(false);

  const loadAll = () => {
    apiFetch<{ items: any[] }>('/api/v1/security/ssl')
      .then((res) => setCerts(res.items || []))
      .catch(() => {});

    apiFetch<{ items: any[]; enabled: boolean }>('/api/v1/security/uptime')
      .then((res) => {
        setUptimeList(res.items || []);
        setUptimeEnabled(res.enabled);
      })
      .catch(() => {});

    apiFetch('/api/v1/system/status')
      .then((res) => setSshSource(res?.host_metrics?.ssh_log_source || ''))
      .catch(() => {});

    apiFetch('/api/v1/settings')
      .then((res) => {
        const sec = res?.settings?.security;
        if (sec) {
          setSshPolicy({
            enable_ssh_guard: sec.enable_ssh_guard !== false,
            ssh_auto_ban: sec.ssh_auto_ban !== false,
            ssh_tiered_ban: sec.ssh_tiered_ban !== false,
            ssh_max_fails: sec.ssh_max_fails || 5,
          });
        }
      })
      .catch(() => {});

    apiFetch(`/api/v1/security/events?${buildTimeQuery(timeRange)}&category=ssh_brute&page=1&page_size=30`)
      .then((res) => setSshEvents(res.items || []))
      .catch(() => {});
  };

  const handleSaveSSHPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSSH(true);
    try {
      await apiFetch('/api/v1/security/ssh-policy', {
        method: 'POST',
        body: JSON.stringify(sshPolicy),
      });
      notify('SSH 防爆破自动封禁策略已保存并实时生效');
      loadAll();
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setSavingSSH(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [timeRange, refreshTick]);

  const handleRescanSSL = async () => {
    setScanningSSL(true);
    try {
      const res = await apiFetch<{ items: any[] }>('/api/v1/security/ssl/scan', { method: 'POST', body: '{}' });
      setCerts(res.items || []);
      notify(`已完成 ${res.items?.length || 0} 个站点的 HTTPS 证书有效性巡检`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanningSSL(false);
    }
  };

  const handleRescanUptime = async () => {
    setScanningUptime(true);
    try {
      const res = await apiFetch<{ items: any[] }>('/api/v1/security/uptime/scan', { method: 'POST', body: '{}' });
      setUptimeList(res.items || []);
      notify(`已完成 ${res.items?.length || 0} 个真实站点的可用性探活与暗链篡改扫描`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanningUptime(false);
    }
  };

  const toggleUptime = async (enabled: boolean) => {
    setSavingUptime(true);
    try {
      const res = await apiFetch<{ enabled: boolean }>('/api/v1/security/uptime/toggle', {
        method: 'POST',
        body: JSON.stringify({ enable_uptime_check: enabled }),
      });
      setUptimeEnabled(res.enabled);
      notify(res.enabled ? '定时探活已开启' : '定时探活已暂停');
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSavingUptime(false);
    }
  };

  const badgeByLevel = (lvl: string) => {
    if (lvl === 'healthy') return { cls: 'bg-ggreen-tint text-ggreen', text: '证书健康' };
    if (lvl === 'warning') return { cls: 'bg-gyellow-tint text-[#B06000]', text: '即将到期' };
    if (lvl === 'critical') return { cls: 'bg-gred-tint text-gred', text: '高危临期/已过期' };
    return { cls: 'bg-gray-100 text-gmuted', text: '未开放 HTTPS / 不可达' };
  };

  return (
    <div className="space-y-5">
      {/* 1. Active Site Availability & Dark-Link Tamper Patrol (Feature D) */}
      <MotionCard index={0} className="overflow-hidden">
        <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <HeartPulse className="w-4 h-4 text-gblue" />
              <h2 className="text-base font-semibold text-gtext">网站探活与暗链篡改检测</h2>
            </div>
            <p className="text-xs text-gmuted">
              每 3 分钟自动对站点发起 HTTP/HTTPS 拨测，检测宕机、响应耗时及页面违规词篡改
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex min-h-11 items-center gap-2 text-xs font-medium">
            <input type="checkbox" checked={uptimeEnabled === true} disabled={savingUptime || uptimeEnabled === null}
              onChange={(e) => toggleUptime(e.target.checked)} />
            定时探活与暗链扫描
          </label>
          <button onClick={handleRescanUptime} disabled={scanningUptime} className="g-btn-primary !text-xs">
            <RefreshCw className={`w-4 h-4 ${scanningUptime ? 'animate-spin' : ''}`} />
            {scanningUptime ? '正在拨测扫描...' : '立即全站探活与暗链扫描'}
          </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-5">探测站点</th>
                <th className="py-3 px-4">存活状态</th>
                <th className="py-3 px-4">HTTP 状态码</th>
                <th className="py-3 px-4">首包响应耗时</th>
                <th className="py-3 px-4">暗链 / 敏感词篡改检测</th>
                <th className="py-3 px-5 text-right">最近巡检时间</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {uptimeList.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-gmuted">
                    暂无真实托管站点探活记录（演示站点自动跳过；接入真实站点后可点击右上角立即巡检）
                  </td>
                </tr>
              )}
              {uptimeList.map((u) => (
                <tr key={u.site_id} className="hover:bg-gsurface/60">
                  <td className="py-3 px-5">
                    <div className="font-semibold text-gtext">{u.site_name}</div>
                    <div className="font-mono text-[11px] text-gmuted">{u.probe_url}</div>
                  </td>
                  <td className="py-3 px-4">
                    {u.reachable ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-ggreen-tint text-ggreen font-semibold text-[11px]">
                        <CheckCircle2 className="w-3 h-3" />
                        在线正常
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-gred-tint text-gred font-semibold text-[11px]">
                        <AlertOctagon className="w-3 h-3" />
                        异常 / 不可达
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 font-mono font-semibold">{u.status_code || u.error || '-'}</td>
                  <td className="py-3 px-4 font-mono">{u.latency_ms ? `${u.latency_ms.toFixed(1)} ms` : '-'}</td>
                  <td className="py-3 px-4">
                    {u.tamper_detected ? (
                      <span className="px-2.5 py-0.5 rounded-full bg-gred-tint text-gred font-semibold">
                        🚨 发现违规词: {u.tamper_keyword}
                      </span>
                    ) : (
                      <span className="text-ggreen font-medium">✓ 未见暗链篡改</span>
                    )}
                  </td>
                  <td className="py-3 px-5 text-right text-gmuted">{formatUnixTime(u.checked_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </MotionCard>

      {/* 2. SSL Certificate Health Inspector */}
      <MotionCard index={1} className="overflow-hidden">
        <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-ggreen" />
              <h2 className="text-base font-semibold text-gtext">托管网站 SSL / TLS 证书到期巡检中心</h2>
            </div>
            <p className="text-xs text-gmuted">
              每 6 小时检测站点 HTTPS 证书剩余天数，临近到期自动通过 Webhook 与邮件预警
            </p>
          </div>
          <button onClick={handleRescanSSL} disabled={scanningSSL} className="g-btn-secondary !text-xs">
            <RefreshCw className={`w-4 h-4 text-gblue ${scanningSSL ? 'animate-spin' : ''}`} />
            {scanningSSL ? '正在握手检测...' : '立即巡检全部站点证书'}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3.5 px-5">检测域名</th>
                <th className="py-3.5 px-4">证书状态</th>
                <th className="py-3.5 px-4">签发机构 (Issuer)</th>
                <th className="py-3.5 px-4">TLS 协议</th>
                <th className="py-3.5 px-4">到期时间</th>
                <th className="py-3.5 px-5 text-right">剩余有效天数</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {certs.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-gmuted">
                    暂无站点证书检测记录，请先添加网站后点击右上角「立即巡检全部站点证书」
                  </td>
                </tr>
              )}
              {certs.map((c) => {
                const b = badgeByLevel(c.status_level);
                return (
                  <tr key={c.site_id + c.domain} className="hover:bg-gsurface/60">
                    <td className="py-3.5 px-5 font-mono font-semibold text-gtext">{c.domain}</td>
                    <td className="py-3.5 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full font-semibold text-[11px] ${b.cls}`}>
                        {b.text}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-gtext">{c.issuer || c.error || '-'}</td>
                    <td className="py-3.5 px-4 font-mono text-gblue">{c.protocol || '-'}</td>
                    <td className="py-3.5 px-4 text-gmuted">
                      {c.not_after ? formatUnixTime(c.not_after) : '-'}
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      {c.not_after ? (
                        <span
                          className={`font-bold text-sm ${
                            c.days_remaining <= 14 ? 'text-gred' : 'text-ggreen'
                          }`}
                        >
                          {c.days_remaining} 天
                        </span>
                      ) : (
                        <span className="text-gmuted">-</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </MotionCard>

      {/* 3. Dedicated SSH Brute-Force Auto-Ban Control & Live Log */}
      <MotionCard index={2} className="overflow-hidden">
        <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 flex-wrap">
              <TerminalSquare className="w-4 h-4 text-gblue" />
              <h2 className="text-base font-semibold text-gtext">服务器宿主机 SSH 防爆破自动封禁与联防记录</h2>
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                  sshPolicy.ssh_auto_ban ? 'bg-ggreen-tint text-ggreen' : 'bg-gray-100 text-gmuted'
                }`}
              >
                {sshPolicy.ssh_auto_ban ? '自动封禁已开启' : '仅审计记录'}
              </span>
            </div>
            <p className="text-xs text-gmuted">
              自动监听 <code className="font-mono">/var/log/auth.log</code>、<code className="font-mono">/var/log/secure</code> 及 <code className="font-mono">systemd-journald</code>，独立触发 SSH 封禁
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-ggreen-tint text-ggreen text-xs font-medium">
            <ShieldCheck className="w-3.5 h-3.5" />
            SSH 守护通道: {sshSource && sshSource !== 'inactive' ? sshSource : '自动就绪'}
          </span>
        </div>

        {/* Dedicated SSH Auto-Ban Policy Bar */}
        <form onSubmit={handleSaveSSHPolicy} className="p-4 bg-gsurface/70 border-b border-gdivider space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-5">
              <label className="inline-flex items-center gap-2 font-semibold text-gtext cursor-pointer">
                <input
                  type="checkbox"
                  checked={sshPolicy.enable_ssh_guard}
                  onChange={(e) => setSshPolicy({ ...sshPolicy, enable_ssh_guard: e.target.checked })}
                  className="rounded text-gblue"
                />
                <span>开启 SSH 日志实时监控</span>
              </label>

              <label className="inline-flex items-center gap-2 font-semibold text-ggreen cursor-pointer">
                <input
                  type="checkbox"
                  checked={sshPolicy.ssh_auto_ban}
                  onChange={(e) => setSshPolicy({ ...sshPolicy, ssh_auto_ban: e.target.checked })}
                  className="rounded text-ggreen"
                />
                <span>超阈值自动封禁 SSH 端口（独立生效）</span>
              </label>

              <label className="inline-flex items-center gap-2 font-medium text-gtext cursor-pointer">
                <input
                  type="checkbox"
                  checked={sshPolicy.ssh_tiered_ban}
                  onChange={(e) => setSshPolicy({ ...sshPolicy, ssh_tiered_ban: e.target.checked })}
                  className="rounded text-gblue"
                />
                <span>启用阶梯封禁（15 分钟 → 2 小时 → 24 小时 → 7 天，自动封禁永不永久误锁）</span>
              </label>
            </div>

            <div className="flex items-center gap-2.5">
              <span className="text-gmuted">5 分钟失败阈值:</span>
              <input
                type="number"
                min={2}
                max={50}
                value={sshPolicy.ssh_max_fails}
                onChange={(e) => setSshPolicy({ ...sshPolicy, ssh_max_fails: Number(e.target.value) })}
                className="g-input !w-20 !py-1 text-center font-mono bg-white"
              />
              <span className="text-gmuted">次</span>
              <button type="submit" disabled={savingSSH} className="g-btn-primary !py-1.5 !px-3.5 !text-xs">
                <Save className="w-3.5 h-3.5" />
                {savingSSH ? '保存中...' : '保存 SSH 策略'}
              </button>
            </div>
          </div>
          <div className="text-[11px] text-gmuted">
            🛡️ 防锁死承诺：已登录本面板的管理员 IP、全局白名单 IP 及本机回环地址享有永久免死保护；仅对连续爆破者限时拦截 SSH 端口并自动到期释放。
          </div>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-gsurface border-b border-gdivider text-gmuted">
              <tr>
                <th className="py-3 px-5">捕获时间</th>
                <th className="py-3 px-4">爆破来源 IP</th>
                <th className="py-3 px-4">归属地与运营商</th>
                <th className="py-3 px-4">攻击详情</th>
                <th className="py-3 px-4 text-right">累计次数</th>
                <th className="py-3 px-5 text-right">状态 / 操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gdivider">
              {sshEvents.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-gmuted">
                    当前时段未检测到针对服务器 SSH 端口的密码暴力破解行为
                  </td>
                </tr>
              )}
              {sshEvents.map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => onInspectEvent(ev.id)}
                  className="hover:bg-gblue-tint/25 cursor-pointer transition"
                >
                  <td className="py-3 px-5 text-gmuted">{formatUnixTime(ev.timestamp)}</td>
                  <td className="py-3 px-4 font-mono font-semibold text-gtext">{ev.source_ip}</td>
                  <td className="py-3 px-4 text-gmuted">
                    {[ev.country, ev.province, ev.isp].filter(Boolean).join(' · ')}
                  </td>
                  <td className="py-3 px-4 text-gtext">{ev.payload_snippet}</td>
                  <td className="py-3 px-4 text-right font-semibold text-gred">{ev.hit_count}</td>
                  <td className="py-3 px-5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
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
                        <span className="px-2.5 py-0.5 rounded-full bg-gred-tint text-gred font-medium">
                          曾记录 SSH 封禁
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onBlockIP(ev.source_ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-gred-tint text-gred hover:bg-gred hover:text-white transition font-medium"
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
    </div>
  );
};

import React, { useEffect, useState } from 'react';
import { Lock, RefreshCw, ShieldCheck, TerminalSquare, ShieldBan, FileSearch } from 'lucide-react';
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
  const [scanning, setScanning] = useState(false);
  const [sshEvents, setSshEvents] = useState<any[]>([]);

  const loadCerts = () => {
    apiFetch<{ items: any[] }>('/api/v1/security/ssl')
      .then((res) => setCerts(res.items || []))
      .catch(() => {});
  };

  const loadSSH = () => {
    apiFetch(`/api/v1/security/events?${buildTimeQuery(timeRange)}&category=ssh_brute&page=1&page_size=30`)
      .then((res) => setSshEvents(res.items || []))
      .catch(() => {});
  };

  useEffect(() => {
    loadCerts();
    loadSSH();
  }, [timeRange, refreshTick]);

  const handleRescanSSL = async () => {
    setScanning(true);
    try {
      const res = await apiFetch<{ items: any[] }>('/api/v1/security/ssl/scan', { method: 'POST' });
      setCerts(res.items || []);
      notify(`已完成 ${res.items?.length || 0} 个站点的 HTTPS 证书有效性巡检`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setScanning(false);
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
      {/* SSL Certificate Health Inspector */}
      <MotionCard index={0} className="overflow-hidden">
        <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-ggreen" />
              <h2 className="text-base font-semibold text-gtext">托管网站 SSL / TLS 证书到期巡检中心</h2>
            </div>
            <p className="text-xs text-gmuted">
              后台每 6 小时自动检测所有站点 HTTPS 证书链有效天数，低于预警阈值时自动通过 Webhook 机器人推送续签提醒
            </p>
          </div>
          <button onClick={handleRescanSSL} disabled={scanning} className="g-btn-primary">
            <RefreshCw className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? '正在握手检测...' : '立即巡检全部站点证书'}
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

      {/* Host SSH Brute-Force Protection Log */}
      <MotionCard index={1} className="overflow-hidden">
        <div className="p-5 border-b border-gdivider flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <TerminalSquare className="w-4 h-4 text-gblue" />
              <h2 className="text-base font-semibold text-gtext">服务器宿主机 SSH 登录暴力破解联防记录</h2>
            </div>
            <p className="text-xs text-gmuted">
              在 Linux 服务器上自动只读监听 <code className="font-mono">/var/log/auth.log</code> 与 <code className="font-mono">/var/log/secure</code>，连续猜解密码超阈值时自动联动内核防火墙拉黑 IP
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-ggreen-tint text-ggreen text-xs font-medium">
            <ShieldCheck className="w-3.5 h-3.5" />
            SSH 实时守护中
          </span>
        </div>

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
                          已自动封禁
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

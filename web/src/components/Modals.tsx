import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { X, ShieldBan, Copy, Check, Code2, Terminal, AlertCircle } from 'lucide-react';
import { apiFetch, formatBytes, formatUnixTime, statusColorClass } from '../api';
import { MotionModal, SlidingTabs } from './MotionPrimitives';

// ==================== 1. Block IP Firewall Modal ====================

export const BlockIPModal: React.FC<{
  ip: string | null;
  siteId?: string;
  onClose: () => void;
  onSuccess: () => void;
  notify: (msg: string, isErr?: boolean) => void;
}> = ({ ip, siteId = 'all', onClose, onSuccess, notify }) => {
  const [targetIP, setTargetIP] = useState(ip || '');
  const [duration, setDuration] = useState<number>(86400);
  const [reason, setReason] = useState('高频异常请求 / 恶意扫描');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (ip !== null) setTargetIP(ip);
  }, [ip]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetIP.trim()) return;
    setSubmitting(true);
    try {
      await apiFetch('/api/v1/firewall/blocks', {
        method: 'POST',
        body: JSON.stringify({
          ip: targetIP.trim(),
          reason: reason.trim(),
          site_id: siteId,
          duration_sec: duration,
        }),
      });
      notify(`已在系统内核防火墙层封禁 ${targetIP}`);
      onSuccess();
      onClose();
    } catch (err: any) {
      notify(err.message || '封禁失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const durations = [
    { label: '10 分钟', val: 600 },
    { label: '1 小时', val: 3600 },
    { label: '24 小时', val: 86400 },
    { label: '7 天', val: 7 * 86400 },
    { label: '永久封禁', val: 0 },
  ];

  return (
    <MotionModal open={ip !== null} onClose={onClose} maxWidthClass="max-w-md">
      <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
        <div className="flex items-center gap-2 text-base font-semibold text-gtext">
          <ShieldBan className="w-5 h-5 text-gred" />
          <span>内核防火墙一键拉黑 IP</span>
        </div>
        <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted transition">
          <X className="w-5 h-5" />
        </button>
      </div>
      <form onSubmit={handleSubmit} className="p-6 space-y-4">
        <div className="bg-gblue-tint/60 border border-gblue/20 rounded-xl p-3 text-xs text-gtext leading-relaxed">
          零侵入模式：封禁规则直接下发至 Linux 系统防火墙独立集合（<code className="font-mono">trace_drop</code>），绝不修改 Nginx 配置文件，自动豁免管理员当前登录 IP 与白名单网段。
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">目标 IP 或 CIDR 网段（如 1.2.3.0/24）</label>
          <input
            value={targetIP}
            onChange={(e) => setTargetIP(e.target.value)}
            placeholder="例如 183.60.12.99 或 183.60.12.0/24"
            className="g-input font-mono"
            required
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">封禁时长（到期自动解封）</label>
          <div className="flex flex-wrap gap-2">
            {durations.map((d) => (
              <button
                type="button"
                key={d.val}
                onClick={() => setDuration(d.val)}
                className={`g-chip border ${
                  duration === d.val
                    ? 'bg-gblue-tint border-gblue text-gblue'
                    : 'bg-white border-gborder text-gmuted hover:bg-gsurface'
                }`}
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-gmuted mb-1.5">封禁原因备注</label>
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className="g-input"
            placeholder="填写封禁备注便于日后审计"
          />
        </div>
        <div className="pt-2 flex justify-end gap-2.5">
          <button type="button" onClick={onClose} className="g-btn-secondary">
            取消
          </button>
          <button type="submit" disabled={submitting} className="g-btn-primary !bg-gred hover:!bg-[#B3261E]">
            {submitting ? '正在下发规则...' : '立即封禁'}
          </button>
        </div>
      </form>
    </MotionModal>
  );
};

// ==================== 2. Zero-Intrusion Nginx Enhanced Log Snippet Modal ====================

export const SnippetModal: React.FC<{
  open: boolean;
  siteId?: string;
  logPath?: string;
  onClose: () => void;
}> = ({ open, siteId = 'all', logPath = '', onClose }) => {
  const [data, setData] = useState<any>(null);
  const [tab, setTab] = useState<'json_native' | 'openresty_lua'>('json_native');
  const [postMode, setPostMode] = useState<'500_only' | 'all' | 'off'>('500_only');
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    if (!open) return;
    const params = new URLSearchParams();
    if (siteId) params.set('site_id', siteId);
    if (logPath) params.set('log_path', logPath);
    params.set('post_mode', postMode);
    apiFetch(`/api/v1/snippets?${params.toString()}`)
      .then((res) => {
        setData(res);
        if (res?.env?.recommended_tab) {
          setTab(res.env.recommended_tab);
        }
      })
      .catch(() => {});
  }, [open, siteId, logPath, postMode]);

  const copyText = (key: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 2000);
  };

  return (
    <MotionModal open={open} onClose={onClose} maxWidthClass="max-w-3xl">
      <div className="max-h-[86vh] flex flex-col">
        <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
          <div className="flex items-center gap-2 text-base font-semibold text-gtext">
            <Code2 className="w-5 h-5 text-gblue" />
            <span>零侵入 Nginx / OpenResty 增强日志配置生成器</span>
          </div>
          <button onClick={onClose} className="p-1 rounded-full hover:bg-gsurface text-gmuted transition">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-4">
          <div className="bg-gsurface border border-gdivider rounded-xl p-3.5 text-xs space-y-1">
            <div className="font-medium text-gtext">
              默认零侵入原则：Trace 面板已可直接解析标准 Nginx 日志；仅当你希望额外记录「客户端源端口、接口耗时、完整转发链、POST 请求原文」时，按需复制下方片段。
            </div>
            {data?.env && (
              <div className="text-gmuted">
                宿主机环境检测：
                {data.env.detected
                  ? ` 已检测到 ${data.env.version} (${data.env.has_lua_module ? '支持 OpenResty/Lua 模块' : '标准原生 Nginx'})`
                  : ' 未在当前进程环境检测到 Nginx 二进制，默认展示通用方案'}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <SlidingTabs
              layoutId="snippet-mode-tabs"
              value={tab}
              onChange={setTab}
              options={[
                { key: 'json_native', label: '方案 A：原生 Nginx 通用版（零 Lua 依赖）' },
                { key: 'openresty_lua', label: '方案 B：OpenResty / 宝塔 Lua 深度增强版' },
              ]}
            />

            {tab === 'openresty_lua' && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-gmuted">POST 原文策略：</span>
                <select
                  value={postMode}
                  onChange={(e) => setPostMode(e.target.value as any)}
                  className="px-3 py-1.5 rounded-lg border border-gborder bg-white text-xs"
                >
                  <option value="500_only">仅 500 错误请求记录 POST 原文（推荐）</option>
                  <option value="all">记录所有 POST/PUT 请求原文</option>
                  <option value="off">不记录 POST 原文</option>
                </select>
              </div>
            )}
          </div>

          {data && (
            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">第一步：全局 http {'{ ... }'} 块配置（只需添加一次）</span>
                  <button
                    onClick={() => copyText('http', tab === 'json_native' ? data.native_json_http : data.openresty_http)}
                    className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                  >
                    {copiedKey === 'http' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'http' ? '已复制' : '复制代码'}
                  </button>
                </div>
                <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                  {tab === 'json_native' ? data.native_json_http : data.openresty_http}
                </pre>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">第二步：对应网站 server {'{ ... }'} 块配置</span>
                  <button
                    onClick={() => copyText('srv', tab === 'json_native' ? data.native_json_server : data.openresty_server)}
                    className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                  >
                    {copiedKey === 'srv' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedKey === 'srv' ? '已复制' : '复制代码'}
                  </button>
                </div>
                <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                  {tab === 'json_native' ? data.native_json_server : data.openresty_server}
                </pre>
              </div>

              <div className="text-xs text-gmuted flex items-center gap-2">
                <Terminal className="w-4 h-4 text-gblue shrink-0" />
                <span>
                  粘贴完成后执行 <code className="bg-gsurface px-1.5 py-0.5 rounded border border-gdivider font-mono">nginx -t && nginx -s reload</code>，Trace 面板会自动无感识别新格式。
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </MotionModal>
  );
};

// ==================== 3. Google Cloud Logging Smooth Slide-Over Drawer ====================

export const LogDetailDrawer: React.FC<{
  entry: any | null;
  onClose: () => void;
  onBlockIP: (ip: string) => void;
}> = ({ entry, onClose, onBlockIP }) => {
  const [copiedBody, setCopiedBody] = useState(false);

  let formattedPost = entry?.post_body || '';
  if (formattedPost) {
    try {
      formattedPost = JSON.stringify(JSON.parse(formattedPost), null, 2);
    } catch {
      // keep plain text
    }
  }

  return (
    <AnimatePresence>
      {entry && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[1px] flex justify-end"
          onClick={onClose}
        >
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', stiffness: 400, damping: 36 }}
            className="bg-white w-full max-w-2xl h-full border-l border-gborder shadow-2xl flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-gdivider flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${statusColorClass(entry.status)}`}>
                    HTTP {entry.status}
                  </span>
                  <span className="text-xs font-mono font-semibold text-gblue bg-gblue-tint px-2 py-0.5 rounded">
                    {entry.method}
                  </span>
                  <span className="text-xs text-gmuted tabular-nums">{formatUnixTime(entry.timestamp)}</span>
                </div>
                <div className="text-sm font-mono text-gtext mt-1.5 break-all line-clamp-2">{entry.uri}</div>
              </div>
              <button onClick={onClose} className="p-1.5 rounded-full hover:bg-gsurface text-gmuted transition">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 flex-1 text-sm">
              <div className="flex items-center justify-between bg-gsurface p-3.5 rounded-xl border border-gdivider">
                <div>
                  <div className="text-xs text-gmuted">真实访客 IP（等保溯源含源端口）</div>
                  <div className="font-mono font-semibold text-gtext mt-0.5">
                    {entry.remote_ip}
                    {entry.remote_port > 0 && <span className="text-gblue ml-1">:{entry.remote_port}</span>}
                    <span className="ml-2 text-xs font-sans font-normal text-gmuted">
                      {[entry.country, entry.province, entry.city, entry.isp].filter(Boolean).join(' · ')}
                    </span>
                  </div>
                </div>
                <button
                  onClick={() => onBlockIP(entry.remote_ip)}
                  className="g-btn-secondary !border-gred/40 !text-gred hover:!bg-gred-tint !py-1.5 !px-3 !text-xs"
                >
                  <ShieldBan className="w-3.5 h-3.5" />
                  封禁此 IP
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <InfoCell label="所属站点" value={entry.site_name || entry.host || entry.site_id} />
                <InfoCell label="访问域名 (Host)" value={entry.host || '-'} mono />
                <InfoCell label="客户端源端口 ($remote_port)" value={entry.remote_port > 0 ? String(entry.remote_port) : '未开启增强日志'} mono />
                <InfoCell label="直连对端 IP ($remote_addr)" value={entry.direct_ip || entry.remote_ip} mono />
                <InfoCell label="完整代理转发 IP 链 (X-Forwarded-For)" value={entry.x_forwarded_for || '直连无代理'} mono span2 />
                <InfoCell label="协议版本" value={entry.protocol || 'HTTP/1.1'} mono />
                <InfoCell
                  label="响应耗时 / 传输大小"
                  value={`${entry.request_time_ms ? entry.request_time_ms.toFixed(2) + ' ms' : '-'}  /  ${formatBytes(entry.bytes_sent)}`}
                />
                <InfoCell
                  label="客户端环境 / 蜘蛛标识"
                  value={
                    entry.spider_label
                      ? `🕷️ ${entry.spider_label} (${entry.spider_name})`
                      : `${entry.device_type} · ${entry.os} · ${entry.browser}`
                  }
                  span2
                />
                <InfoCell label="访问来路 (Referer)" value={entry.referer || '直接访问 (Direct)'} mono span2 />
                <InfoCell label="完整 User-Agent" value={entry.user_agent || '-'} mono span2 />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-gtext">POST 请求原文 (Request Body)</span>
                  {formattedPost && (
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(formattedPost);
                        setCopiedBody(true);
                        setTimeout(() => setCopiedBody(false), 1800);
                      }}
                      className="inline-flex items-center gap-1 text-xs text-gblue hover:underline"
                    >
                      {copiedBody ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedBody ? '已复制原文' : '复制原文'}
                    </button>
                  )}
                </div>
                {formattedPost ? (
                  <pre className="bg-[#202124] text-[#E8EAED] rounded-xl p-4 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all max-h-72">
                    {formattedPost}
                  </pre>
                ) : (
                  <div className="bg-gsurface border border-gdivider rounded-xl p-4 text-xs text-gmuted flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>当前请求未携带或未记录 POST 请求原文。</span>
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};

const InfoCell: React.FC<{ label: string; value: string; mono?: boolean; span2?: boolean }> = ({
  label,
  value,
  mono,
  span2,
}) => (
  <div className={`border border-gdivider rounded-xl p-3 bg-white ${span2 ? 'col-span-2' : ''}`}>
    <div className="text-[11px] text-gmuted mb-1">{label}</div>
    <div className={`text-xs text-gtext break-all ${mono ? 'font-mono' : 'font-medium'}`}>{value}</div>
  </div>
);

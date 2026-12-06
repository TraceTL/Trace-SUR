import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { UserPlus, Lock, User, CheckCircle2, ShieldCheck, MapPin, ArrowRight } from 'lucide-react';
import { TLLogo } from '../components/TLLogo';
import { apiFetch } from '../api';
import { CHINA_PROVINCE_COORDS } from '../maps/geoCoords';
import { MATERIAL_EASE } from '../components/MotionPrimitives';

export const SetupWizardPage: React.FC<{
  baotaInfo: any;
  onCompleted: (username: string) => void;
}> = ({ baotaInfo, onCompleted }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [defendedRegion, setDefendedRegion] = useState('北京');
  const [baotaCompat, setBaotaCompat] = useState<boolean>(!!baotaInfo?.detected);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const regionChoices = [...Object.keys(CHINA_PROVINCE_COORDS), '新加坡', '美国', '日本', '德国'];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (username.trim().length < 2) {
      setError('管理员账号至少需要 2 个字符');
      return;
    }
    if (password.length < 6) {
      setError('登录密码长度至少需要 6 位');
      return;
    }
    if (password !== confirmPassword) {
      setError('两次输入的密码不一致，请重新核对');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiFetch<{ username: string }>('/api/v1/public/setup', {
        method: 'POST',
        body: JSON.stringify({
          username: username.trim(),
          password,
          defended_region: defendedRegion,
          baota_compat_mode: baotaCompat,
        }),
      });
      onCompleted(res.username || username.trim());
    } catch (err: any) {
      setError(err.message || '初始化注册失败');
    } finally {
      setSubmitting(false);
    }
  };

  const pwStrength =
    password.length === 0 ? 0 : password.length < 6 ? 1 : password.length < 10 ? 2 : 3;

  return (
    <div className="min-h-screen bg-gsurface flex flex-col items-center justify-center p-4">
      <motion.div
        initial={{ opacity: 0, y: 18, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.32, ease: MATERIAL_EASE }}
        className="w-full max-w-[490px] bg-white border border-gborder rounded-2xl px-9 py-10 shadow-[0_2px_10px_rgba(60,64,67,0.08)]"
      >
        <div className="flex flex-col items-center text-center mb-7">
          <TLLogo compact />
          <div className="mt-3 inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-gblue-tint text-gblue text-xs font-semibold">
            <UserPlus className="w-3.5 h-3.5" />
            <span>首次安装初始化 · 创建管理员</span>
          </div>
          <h1 className="text-[22px] font-medium text-gtext mt-3">欢迎部署 Trace 监控与安全面板</h1>
          <p className="text-xs text-gmuted mt-1 leading-relaxed">
            请注册此服务器的唯一管理员账号。提交完成后，此初始化注册入口将自动永久关闭以保障安全。
          </p>
        </div>

        {/* Baota Panel Auto-Detection Banner */}
        {baotaInfo?.detected ? (
          <div className="mb-5 p-3.5 rounded-xl bg-ggreen-tint/70 border border-ggreen/30 flex items-start gap-2.5 text-xs">
            <CheckCircle2 className="w-4 h-4 text-ggreen shrink-0 mt-0.5" />
            <div className="space-y-1 flex-1">
              <div className="font-semibold text-gtext">
                已检测到服务器安装有宝塔面板（端口 {baotaInfo.panel_port}）
              </div>
              <div className="text-gmuted leading-relaxed">
                已为您自动勾选「宝塔零冲突兼容模式」：自动识别 `/www/wwwlogs` 站点、过滤内置 `phpmyadmin`、0 历史回放不卡机、防火墙仅保护 80/443 端口。
              </div>
              <label className="inline-flex items-center gap-2 pt-1 font-medium text-gtext cursor-pointer">
                <input
                  type="checkbox"
                  checked={baotaCompat}
                  onChange={(e) => setBaotaCompat(e.target.checked)}
                  className="rounded text-ggreen"
                />
                <span>启用宝塔面板深度兼容模式</span>
              </label>
            </div>
          </div>
        ) : (
          <div className="mb-5 p-3 rounded-xl bg-gsurface border border-gdivider flex items-center justify-between text-xs">
            <span className="text-gmuted">环境检测：标准独立 Nginx / OpenResty 服务器环境</span>
            <label className="inline-flex items-center gap-1.5 cursor-pointer text-gtext font-medium">
              <input
                type="checkbox"
                checked={baotaCompat}
                onChange={(e) => setBaotaCompat(e.target.checked)}
                className="rounded text-gblue"
              />
              <span>手动开启宝塔兼容</span>
            </label>
          </div>
        )}

        {error && (
          <div className="mb-4 px-3.5 py-2.5 rounded-xl bg-gred-tint text-gred text-xs font-medium">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          <div>
            <label className="block font-medium text-gmuted mb-1.5">设置管理员用户名</label>
            <div className="relative">
              <User className="w-4 h-4 text-gmuted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="g-input !pl-10 !py-2.5"
                placeholder="例如 admin 或你的专属账号名"
                required
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-gmuted mb-1.5">设置登录密码（至少 6 位）</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-gmuted absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="g-input !pl-10 !py-2.5"
                  placeholder="输入高强度密码"
                  autoFocus
                  required
                />
              </div>
            </div>
            <div>
              <label className="block font-medium text-gmuted mb-1.5">确认登录密码</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-gmuted absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="g-input !pl-10 !py-2.5"
                  placeholder="再次输入密码"
                  required
                />
              </div>
            </div>
          </div>

          {password.length > 0 && (
            <div className="flex items-center gap-2">
              <div className="flex-1 h-1.5 rounded-full bg-gsurface overflow-hidden flex gap-1">
                <div className={`h-full flex-1 rounded-full ${pwStrength >= 1 ? 'bg-gred' : ''}`} />
                <div className={`h-full flex-1 rounded-full ${pwStrength >= 2 ? 'bg-gyellow' : ''}`} />
                <div className={`h-full flex-1 rounded-full ${pwStrength >= 3 ? 'bg-ggreen' : ''}`} />
              </div>
              <span className="text-[11px] text-gmuted">
                密码强度: {pwStrength === 1 ? '偏弱' : pwStrength === 2 ? '良好' : '强'}
              </span>
            </div>
          )}

          <div>
            <label className="block font-medium text-gmuted mb-1.5">
              服务器所在地域（用于攻击态势地图飞线汇聚中心点）
            </label>
            <div className="relative">
              <MapPin className="w-4 h-4 text-gblue absolute left-3.5 top-1/2 -translate-y-1/2" />
              <select
                value={defendedRegion}
                onChange={(e) => setDefendedRegion(e.target.value)}
                className="g-input !pl-10 !py-2.5"
              >
                {regionChoices.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="pt-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 text-[11px] text-gmuted">
              <ShieldCheck className="w-4 h-4 text-ggreen shrink-0" />
              <span>默认仅监测不自动封 IP，零误杀风险</span>
            </div>
            <motion.button
              whileTap={{ scale: 0.97 }}
              type="submit"
              disabled={submitting}
              className="g-btn-primary !px-6 !py-2.5 shrink-0"
            >
              <span>{submitting ? '正在创建...' : '完成注册并进入面板'}</span>
              <ArrowRight className="w-4 h-4" />
            </motion.button>
          </div>
        </form>
      </motion.div>
    </div>
  );
};

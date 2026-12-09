import React, { useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, CheckCircle2, Gauge, RefreshCw, Shield, Sparkles, Zap } from 'lucide-react';
import {
  Badge, BadgeTone, Button, CardSkeleton, CollapsibleBox, ErrorRetryBanner, FIELD_CLS, FormField,
  InfoBanner, SaveFooterBar, SectionCard, SELECT_CLS, StatTile, ToggleRow, useToast,
} from '../../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../../hooks';
import { clientApi } from '../../../api';
import { SQM_STATUS_CACHE_KEY } from '../../../cacheKeys';
import { ClientSQMApplyResponse, ClientSQMBufferbloatReport, ClientSQMConfig, ClientSQMStatusReport } from '../../../types';

const GRADE_TONE: Record<string, BadgeTone> = {
  'A+': 'ok',
  A: 'ok',
  B: 'accent',
  C: 'warn',
  D: 'danger',
  F: 'danger',
  'N/A': 'warn',
};

const MODE_LABEL: Record<string, string> = {
  not_needed: '链路延迟极佳，无需开启限速',
  upload_only: '建议仅开启上行 CAKE（省 CPU 且不锁千兆下载）',
  bidirectional: '建议开启双向 CAKE 整形',
  invalid_probe: '本次测速采样异常，已自动忽略（未触发限速）',
};

const fmtMs = (v?: number): string => (typeof v === 'number' && !Number.isNaN(v) ? `${v.toFixed(1)} ms` : '-');
const fmtMbps = (v?: number): string => (typeof v === 'number' && v > 0 ? `${v.toFixed(1)} Mbps` : '-');

export const SqmManagerSection: React.FC<{
  busy?: boolean;
  onRefreshStatus?: () => void;
}> = ({ busy = false, onRefreshStatus }) => {
  const { success, toast } = useToast();
  const { isKeyBusy, isBusy, run } = useAsyncAction();
  const { data: status, loading, refreshing, error, setData, refetch } = useCachedQuery<ClientSQMStatusReport>(
    SQM_STATUS_CACHE_KEY, () => clientApi.getSQMStatus(false),
  );

  const [probeReport, setProbeReport] = useState<ClientSQMBufferbloatReport | null>(null);
  const [planUploadMbps, setPlanUploadMbps] = useState('');
  const [planDownloadMbps, setPlanDownloadMbps] = useState('');
  const [iface, setIface] = useState('');
  const [uploadKbps, setUploadKbps] = useState('40000');
  const [downloadKbps, setDownloadKbps] = useState('0');
  const [diffserv, setDiffserv] = useState('diffserv4');
  const [linkLayer, setLinkLayer] = useState('ethernet');
  const [overhead, setOverhead] = useState('44');
  const [nat, setNat] = useState(true);
  const [ackFilter, setAckFilter] = useState(false);

  const hydrateForm = (cfg?: ClientSQMConfig, detectedIface?: string) => {
    setIface(cfg?.interface || detectedIface || '');
    setUploadKbps(String(cfg?.uploadKbps || 40000));
    setDownloadKbps(String(cfg?.downloadKbps ?? 0));
    setDiffserv(cfg?.diffserv || 'diffserv4');
    setLinkLayer(cfg?.linkLayer || 'ethernet');
    setOverhead(String(cfg?.overhead ?? 44));
    setNat(cfg?.nat !== false);
    setAckFilter(Boolean(cfg?.ackFilter));
  };

  useEffect(() => {
    if (status) {
      hydrateForm(status.config, status.interface);
      if (status.lastProbe && !probeReport) setProbeReport(status.lastProbe);
    }
  }, [status]);

  const savedCfg = status?.config;
  const parsedUp = Number.parseInt(uploadKbps, 10) || 0;
  const parsedDown = Number.parseInt(downloadKbps, 10) || 0;
  const parsedOverhead = Number.parseInt(overhead, 10) || 0;

  const hasChanges = useMemo(() => {
    if (!savedCfg) return false;
    return (iface.trim() !== (savedCfg.interface || status?.interface || '').trim()) ||
      parsedUp !== (savedCfg.uploadKbps || 0) ||
      parsedDown !== (savedCfg.downloadKbps || 0) ||
      diffserv !== (savedCfg.diffserv || 'diffserv4') ||
      linkLayer !== (savedCfg.linkLayer || 'ethernet') ||
      parsedOverhead !== (savedCfg.overhead || 44) ||
      nat !== (savedCfg.nat !== false) ||
      ackFilter !== Boolean(savedCfg.ackFilter);
  }, [savedCfg, status?.interface, iface, parsedUp, parsedDown, diffserv, linkLayer, parsedOverhead, nat, ackFilter]);

  const toggling = isKeyBusy('toggle'), saving = isKeyBusy('save'), probing = isKeyBusy('probe');
  const allBusy = busy || isBusy;

  const applySQM = (nextEnabled: boolean, actionKey: 'toggle' | 'save') => {
    if (nextEnabled && parsedUp <= 0 && parsedDown <= 0) {
      toast('请先执行 Bufferbloat 实测或填写合法的限速带宽 (kbps)', 'error');
      return;
    }
    const payload: ClientSQMConfig = nextEnabled
      ? {
          enabled: true,
          interface: iface.trim() || status?.interface,
          uploadKbps: parsedUp,
          downloadKbps: parsedDown,
          qdisc: 'cake',
          diffserv,
          linkLayer,
          overhead: parsedOverhead,
          nat,
          ackFilter,
        }
      : { enabled: false };

    if (nextEnabled && !status?.installed) {
      toast('首次开启将自动安装 kmod-sched-cake 与 tc 依赖并加载内核队列，请稍候…', 'info', 6000);
    }
    void run(actionKey, () => clientApi.saveSQMConfig(payload), {
      errorMessage: nextEnabled ? '启用或应用 SQM/CAKE 流控失败' : '停用 SQM/CAKE 失败',
      onSuccess: (res: ClientSQMApplyResponse) => {
        if (res.status) setData(res.status);
        onRefreshStatus?.();
        success(res.message || (nextEnabled ? 'SQM / CAKE 智能队列已启用' : 'SQM 已停用并清理规则'));
        if (res.warnings?.length) toast(res.warnings.join('；'), 'info', 7000);
      },
    });
  };

  const applyProbeRecommendation = (rep: ClientSQMBufferbloatReport) => {
    if (rep.probeValid === false || rep.recommendedMode === 'invalid_probe') return;
    if (rep.wanInterface) setIface(rep.wanInterface);
    if (rep.recommendedUploadKbps > 0) setUploadKbps(String(rep.recommendedUploadKbps));
    if (rep.recommendedMode === 'bidirectional' && rep.recommendedDownloadKbps > 0) {
      setDownloadKbps(String(rep.recommendedDownloadKbps));
    } else {
      setDownloadKbps('0');
    }
    success('已将实测推荐参数填入下方配置框，确认无误后点击保存即可应用');
  };

  const handleRunProbe = () => {
    const parsePlan = (raw: string): number | null => {
      const trimmed = raw.trim();
      if (!trimmed) return 0;
      const n = Number(trimmed);
      if (!Number.isInteger(n) || n < 0 || n > 10000) return null;
      return n;
    };
    const upPlan = parsePlan(planUploadMbps);
    const downPlan = parsePlan(planDownloadMbps);
    if (upPlan === null || downPlan === null) {
      toast('签约带宽需为 0~10000 之间的整数 (Mbps)', 'error');
      return;
    }
    void run(
      'probe',
      () =>
        clientApi.probeSQMBufferbloat({
          wanInterface: iface.trim() || undefined,
          ...(upPlan > 0 ? { planUploadMbps: upPlan } : {}),
          ...(downPlan > 0 ? { planDownloadMbps: downPlan } : {}),
        }),
      {
        errorMessage: 'Bufferbloat 实测失败',
        onSuccess: (res) => {
          setProbeReport(res.report);
          const invalid = res.report.probeValid === false || res.report.recommendedMode === 'invalid_probe';
          if (invalid) {
            toast('本次测速采样异常，结果仅供参考，请稍后重试', 'warn');
          } else {
            success(`Bufferbloat 实测完成：评级 ${res.report.grade}`);
          }
        },
      },
    );
  };

  if (loading && !status) return <div className="space-y-4"><CardSkeleton rows={3} /><CardSkeleton rows={4} /></div>;
  if (error && !status) return <SectionCard title="SQM / CAKE 智能流控加载失败"><ErrorRetryBanner error={error} label="加载失败" onRetry={() => void refetch(false)} /></SectionCard>;
  if (!status) return null;

  const activeReport = probeReport ?? status.lastProbe;
  const isInvalidProbe = Boolean(
    activeReport && (activeReport.probeValid === false || activeReport.recommendedMode === 'invalid_probe'),
  );
  const healthBadge = !status.supported
    ? <Badge tone="neutral">当前系统不支持</Badge>
    : status.active
      ? <Badge tone="ok" dot>CAKE 整形生效中{status.ingressActive ? ' (双向)' : ' (仅上行)'}</Badge>
      : status.installed
        ? <Badge tone="neutral">模块已就绪 · 未开启</Badge>
        : <Badge tone="neutral">默认关闭 · 按需安装</Badge>;

  return (
    <div className="space-y-4">
      <SectionCard
        title="SQM / CAKE 防卡顿智能队列"
        icon={<Gauge className="w-4 h-4 text-emerald-400" />}
        subtitle="默认关闭 · 消除光猫桥接 + GPON 上行排队膨胀 (Bufferbloat)，保障满载下载/上传时游戏与网页秒开"
        actions={<div className="flex items-center gap-2 flex-wrap">{healthBadge}<Button size="xs" variant="secondary" loading={refreshing} disabled={allBusy} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void refetch(true)}>刷新</Button></div>}
      >
        <div className="space-y-3">
          {error && <ErrorRetryBanner error={error} label="刷新 SQM 状态失败" onRetry={() => void refetch(false)} />}
          {!status.hardwareEligible && status.hardwareWarning && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />} title="硬件资源预警">{status.hardwareWarning}</InfoBanner>
          )}
          <ToggleRow
            icon={<Zap className="w-4 h-4 text-emerald-400" />}
            title="启用 SQM / CAKE 智能队列管理"
            badge={status.packageManager ? <Badge tone="neutral">{status.packageManager}</Badge> : undefined}
            description={status.enabled
              ? `当前托管 WAN 接口：${status.interface || iface || '自动探测'}（${status.cpuCount} 核 CPU）`
              : '建议先运行下方 Bufferbloat 一键实测，由程序自动判断线路是否存在排队膨胀再决定是否开启。'}
            checked={status.enabled}
            disabled={!status.supported || allBusy}
            tone="emerald"
            extra={toggling ? <span className="text-[11px] text-emerald-400">正在{status.enabled ? '清理队列规则' : '安装并配置 CAKE'}…</span> : undefined}
            onChange={(next) => applySQM(next, 'toggle')}
          />

          <div className="rounded-xl border border-subtle bg-surface2/50 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="text-xs font-semibold text-primary flex items-center gap-2">
                  <Activity className="w-3.5 h-3.5 text-sky-400" />
                  <span>Bufferbloat 一键实测与自动启用评估</span>
                  {activeReport && <Badge tone={GRADE_TONE[activeReport.grade] || 'neutral'}>评级 {activeReport.grade}</Badge>}
                </div>
                <p className="text-[11px] text-secondary">并发采样空载 / 下行满载 / 上行满载时的国内直连 TCP RTT 与丢包率（约需 15~20 秒）</p>
              </div>
              <div className="flex items-center gap-2">
                {activeReport && !isInvalidProbe && activeReport.shouldEnable && (
                  <Button size="xs" variant="secondary" disabled={allBusy} icon={<Sparkles className="w-3 h-3 text-emerald-400" />}
                    onClick={() => applyProbeRecommendation(activeReport)}>
                    采用推荐参数
                  </Button>
                )}
                <Button size="xs" variant="primary" loading={probing} disabled={!status.supported || allBusy} icon={<Activity className="w-3 h-3" />}
                  onClick={handleRunProbe}>
                  {probing ? '正在实测膨胀…' : '开始一键实测'}
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-0.5">
              <FormField label="签约上行 Mbps（可选）" hint="留空按实测推算；填写后按签约上行 88% 计算推荐值">
                <input
                  type="number"
                  min={0}
                  max={10000}
                  value={planUploadMbps}
                  disabled={allBusy}
                  onChange={(e) => setPlanUploadMbps(e.target.value)}
                  placeholder="例如 50 或 100（留空自动）"
                  className={`${FIELD_CLS} font-mono`}
                />
              </FormField>
              <FormField label="签约下行 Mbps（可选）" hint="留空默认保护千兆下载不限速；确需下行整形时再填写">
                <input
                  type="number"
                  min={0}
                  max={10000}
                  value={planDownloadMbps}
                  disabled={allBusy}
                  onChange={(e) => setPlanDownloadMbps(e.target.value)}
                  placeholder="例如 1000（留空不锁下载）"
                  className={`${FIELD_CLS} font-mono`}
                />
              </FormField>
            </div>

            {activeReport && (
              <div className="space-y-3">
                <InfoBanner
                  tone={isInvalidProbe || activeReport.shouldEnable ? 'warn' : 'ok'}
                  icon={
                    isInvalidProbe || activeReport.shouldEnable
                      ? <AlertTriangle className="w-4 h-4 text-amber-400" />
                      : <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  }
                  title={MODE_LABEL[activeReport.recommendedMode] || activeReport.recommendedMode}
                >
                  {activeReport.reason}
                  {!isInvalidProbe && activeReport.shouldEnable && (
                    <span className="ml-1 font-mono text-primary">
                      （推荐上行 {activeReport.recommendedUploadKbps} kbps / {activeReport.recommendedMode === 'bidirectional' && activeReport.recommendedDownloadKbps > 0 ? `下行 ${activeReport.recommendedDownloadKbps} kbps` : '下行 0 不限速'}）
                    </span>
                  )}
                </InfoBanner>
                {(activeReport.probeTarget || activeReport.downloadSource) && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-secondary">
                    {activeReport.probeTarget && (
                      <Badge tone="neutral" className="font-mono">TCP 探针：{activeReport.probeTarget}</Badge>
                    )}
                    {activeReport.downloadSource && (
                      <Badge tone="neutral">下载测速源：{activeReport.downloadSource}</Badge>
                    )}
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <StatTile label="空载基准 RTT" value={fmtMs(activeReport.idleRttMs)} sub={`丢包 ${activeReport.idleLossPct.toFixed(1)}%`} />
                  <StatTile label="满载下载 RTT (+膨胀)" value={`${fmtMs(activeReport.downloadRttMs)} (+${activeReport.downloadDeltaMs.toFixed(1)}ms)`}
                    sub={`吞吐 ${fmtMbps(activeReport.downloadMbps)} · 丢包 ${activeReport.downloadLossPct.toFixed(1)}%`}
                    toneClass={isInvalidProbe ? 'text-amber-300' : activeReport.downloadDeltaMs > 45 ? 'text-amber-300' : 'text-emerald-300'} />
                  <StatTile label="满载上传 RTT (+膨胀)" value={`${fmtMs(activeReport.uploadRttMs)} (+${activeReport.uploadDeltaMs.toFixed(1)}ms)`}
                    sub={`吞吐 ${fmtMbps(activeReport.uploadMbps)} · 丢包 ${activeReport.uploadLossPct.toFixed(1)}%`}
                    toneClass={isInvalidProbe ? 'text-amber-300' : activeReport.uploadDeltaMs > 45 ? 'text-rose-300' : 'text-emerald-300'} />
                </div>
              </div>
            )}
          </div>
        </div>
      </SectionCard>

      {status.active && (status.egressStats || status.ingressStats) && (
        <SectionCard title="CAKE 运行统计 (tc -s qdisc)" icon={<Shield className="w-4 h-4 text-sky-400" />}>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {status.egressStats && (
              <StatTile label={`上行出口队列 (${status.interface})`} value={`${status.egressStats.packets.toLocaleString()} pkts`}
                sub={`ECN/Drop: ${status.egressStats.drops} · Overlimits: ${status.egressStats.overlimits}`} />
            )}
            {status.ingressStats && (
              <StatTile label="下行 IFB 队列 (ifb4singctl)" value={`${status.ingressStats.packets.toLocaleString()} pkts`}
                sub={`ECN/Drop: ${status.ingressStats.drops} · Overlimits: ${status.ingressStats.overlimits}`} />
            )}
          </div>
        </SectionCard>
      )}

      <SectionCard title="整形参数与链路封装" subtitle="仅限制上行（下行设 0）即可彻底消除 GPON 缓冲膨胀且几乎零 CPU 损耗；千兆宽带请勿对弱 CPU 开启下行 IFB 整形">
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <FormField label="WAN 出口接口" hint={`当前自动探测：${status.interface || '未知'}`}>
              <input value={iface} disabled={allBusy} onChange={(e) => setIface(e.target.value)} placeholder="例如 pppoe-wan 或 eth0" className={FIELD_CLS} />
            </FormField>
            <FormField label="上行限速 (kbps)" hint="建议取实测满载上行的 85%~90%">
              <input type="number" min={0} max={10000000} value={uploadKbps} disabled={allBusy} onChange={(e) => setUploadKbps(e.target.value)} className={FIELD_CLS} />
            </FormField>
            <FormField label="下行限速 (kbps)" hint={<span className="text-emerald-300/90">下行填 0 = 不限制下载速度（推荐，绝不误锁千兆下载）</span>}>
              <input type="number" min={0} max={10000000} value={downloadKbps} disabled={allBusy} onChange={(e) => setDownloadKbps(e.target.value)} className={FIELD_CLS} />
            </FormField>
          </div>

          <CollapsibleBox title="高级链路开销与 CAKE 选项" badge={<Badge tone="neutral">{diffserv} · {linkLayer} · {parsedOverhead}B</Badge>}>
            <div className="space-y-3 pt-1">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <FormField label="DiffServ 优先级档位">
                  <select value={diffserv} disabled={allBusy} onChange={(e) => setDiffserv(e.target.value)} className={SELECT_CLS}>
                    <option value="diffserv4">diffserv4 (推荐：语音/交互最高优)</option>
                    <option value="diffserv3">diffserv3 (三队列轻量化)</option>
                    <option value="besteffort">besteffort (单队列公平调度)</option>
                  </select>
                </FormField>
                <FormField label="物理链路层封装">
                  <select value={linkLayer} disabled={allBusy} onChange={(e) => setLinkLayer(e.target.value)} className={SELECT_CLS}>
                    <option value="ethernet">Ethernet (光猫桥接 PPPoE / IPoE)</option>
                    <option value="none">None (不补偿)</option>
                    <option value="atm">ATM (传统 DSL)</option>
                  </select>
                </FormField>
                <FormField label="链路帧开销 Overhead (字节)" hint="PPPoE+VLAN 通常为 44">
                  <input type="number" min={0} max={128} value={overhead} disabled={allBusy} onChange={(e) => setOverhead(e.target.value)} className={FIELD_CLS} />
                </FormField>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <ToggleRow title="开启 CAKE NAT 感知 (dual-srchost / dual-dsthost)" description="按局域网设备公平分流，防止单台 BT/网盘机器占满带宽。" checked={nat} disabled={allBusy} onChange={setNat} />
                <ToggleRow title="开启上行 ACK 过滤 (ack-filter)" description="适合非对称上行小水管（如上行 <= 50Mbps）减少 TCP ACK 拥塞。" checked={ackFilter} disabled={allBusy} onChange={setAckFilter} />
              </div>
            </div>
          </CollapsibleBox>

          <SaveFooterBar
            statusNode={status.enabled ? '保存后立即平滑替换当前 WAN 接口 CAKE 队列规则' : '保存参数并启用 SQM/CAKE 智能流控'}
            hasChanges={hasChanges || !status.enabled}
            saving={saving}
            disabled={allBusy}
            saveLabel={status.enabled ? '保存并应用 CAKE' : '保存并启用 SQM'}
            onReset={() => hydrateForm(savedCfg, status.interface)}
            onSave={() => applySQM(true, 'save')}
          />
        </div>
      </SectionCard>
    </div>
  );
};

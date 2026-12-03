import React, { useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, Check, Moon, Pencil, Plus, Sun, Trash2, Unlink2, UserCheck, UserPlus, Users, X } from 'lucide-react';
import {
  ActionModal, Badge, Button, ConfirmDialog, FIELD_CLS, FormField, SELECT_CLS, SectionCard, formatBytes as fmtBytes,
} from '../../../../ui';
import { AuditDeviceProfile, AuditHouseDeviceProfileCard, AuditHousePersonProfile } from '../../../types';
import { CATEGORY_COLORS, formatDwellMinutes } from './profileUtils';

const PRESENCE_META: Record<string, { label: string; tone: 'ok' | 'warn' | 'accent' }> = {
  at_home: { label: '在家', tone: 'ok' },
  returned: { label: '已回家', tone: 'ok' },
  away: { label: '外出', tone: 'warn' },
  sleeping: { label: '睡眠中', tone: 'accent' },
};

export interface HousePersonsSectionProps {
  persons: AuditHousePersonProfile[];
  devices: AuditHouseDeviceProfileCard[];
  busy?: boolean;
  onOpenDeviceByIp: (ip: string, fallbackName?: string, fallbackRole?: string) => void;
  onUpsertPerson: (payload: { id?: string; name: string; deviceIps: string[] }) => Promise<boolean>;
  onUnbindDevice: (deviceIp: string, associatedIps?: string[]) => Promise<void>;
  onDeletePerson: (id: string) => Promise<void>;
}

export const HousePersonsSection: React.FC<HousePersonsSectionProps> = ({
  persons, devices, busy = false, onOpenDeviceByIp, onUpsertPerson, onUnbindDevice, onDeletePerson,
}) => {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | undefined>(undefined);
  const [personName, setPersonName] = useState('');
  const [selectedIps, setSelectedIps] = useState<string[]>([]);
  const [formErr, setFormErr] = useState<string | null>(null);
  const [dissolveTarget, setDissolveTarget] = useState<AuditHousePersonProfile | null>(null);

  const deviceByIp = useMemo(() => new Map(devices.map((d) => [d.deviceIp, d])), [devices]);

  const modalOptions = useMemo(() => {
    const items = devices.map((d) => ({
      ip: d.deviceIp, name: d.deviceName || d.deviceIp, sub: [d.vendor, d.osFamily].filter(Boolean).join(' · '),
      personId: d.personId, personName: d.personName, onlineNow: d.onlineNow,
    }));
    const seen = new Set(items.map((x) => x.ip));
    for (const ip of selectedIps) {
      if (!seen.has(ip)) items.push({ ip, name: ip, sub: '当前周期离线', personId: editingId, personName: undefined, onlineNow: false });
    }
    return items;
  }, [devices, selectedIps, editingId]);

  const openModal = (p?: AuditHousePersonProfile) => {
    setEditingId(p?.personId);
    setPersonName(p?.personName || '');
    const ips = p ? (p.devices?.length ? p.devices.map((d) => d.deviceIp) : p.deviceIps) || [] : [];
    setSelectedIps(Array.from(new Set(ips)));
    setFormErr(null);
    setModalOpen(true);
  };

  const toggleIp = (ip: string) => {
    setSelectedIps((prev) => (prev.includes(ip) ? prev.filter((x) => x !== ip) : [...prev, ip]));
    setFormErr(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = personName.trim();
    if (!trimmed) return setFormErr('请输入成员名称（1–32 个字符）');
    if (selectedIps.length < 2) return setFormErr('请至少选择 2 台设备以组成同人多端分组');
    setFormErr(null);
    if (await onUpsertPerson({ ...(editingId ? { id: editingId } : {}), name: trimmed, deviceIps: selectedIps })) {
      setModalOpen(false);
    }
  };

  return (
    <>
      <SectionCard
        title={`同人多端成员分组${persons.length > 0 ? ` (${persons.length})` : ''}`}
        subtitle="将同一人的手机 / 电脑等多台独立终端手动归组，聚合查看作息与使用时长（不合并 IP 与单设备网络策略）"
        icon={<Users className="w-4 h-4 text-violet-400" />}
        actions={
          <Button size="xs" variant="secondary" disabled={busy || devices.length < 2}
            icon={<UserPlus className="w-3 h-3 text-violet-400" />} onClick={() => openModal()}>
            新建成员分组
          </Button>
        }
      >
        {persons.length === 0 ? (
          <div className="rounded-lg bg-violet-500/6 border border-violet-500/20 px-3 py-2.5 text-xs text-secondary flex flex-wrap items-center justify-between gap-2">
            <span>尚未配置同人多端分组。点击右上角「新建成员分组」，或在「跨设备同频关联」/设备侧写抽屉中一键「设为同一人」。</span>
            {devices.length >= 2 && (
              <Button size="xs" variant="secondary" disabled={busy} icon={<Plus className="w-3 h-3 text-violet-400" />} onClick={() => openModal()}>立即创建</Button>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {persons.map((p) => {
              const pMeta = p.presenceStatus ? PRESENCE_META[p.presenceStatus] : undefined;
              const memberDevices = p.devices?.length
                ? p.devices
                : (p.deviceIps || []).map((ip) => ({
                  deviceIp: ip, deviceName: deviceByIp.get(ip)?.deviceName || ip,
                  deviceRole: deviceByIp.get(ip)?.deviceRole || '', onlineNow: Boolean(deviceByIp.get(ip)?.onlineNow),
                }));
              const sparkMax = Math.max(1, ...(p.hourlySparkline || [1]));
              return (
                <div key={p.personId} className="rounded-xl bg-surface1/80 border border-violet-500/25 p-3 space-y-2.5 min-w-0">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        {p.onlineNow && <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shrink-0" title="名下设备此刻在线" />}
                        <UserCheck className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                        <span className="text-xs font-semibold text-primary truncate">{p.personName}</span>
                        {pMeta && <Badge tone={pMeta.tone}>{pMeta.label}</Badge>}
                        <Badge tone="neutral">{memberDevices.length} 台终端</Badge>
                      </div>
                      {(p.wakeTime || p.sleepTime) && (
                        <div className="flex items-center gap-2.5 text-[11px] text-secondary font-mono tnum">
                          {p.wakeTime && <span className="inline-flex items-center gap-1"><Sun className="w-3 h-3 text-amber-300" />醒 {p.wakeTime}</span>}
                          {p.sleepTime && <span className="inline-flex items-center gap-1"><Moon className="w-3 h-3 text-violet-300" />睡 {p.sleepTime}</span>}
                        </div>
                      )}
                    </div>
                    <div className="flex items-start gap-1.5 shrink-0">
                      <div className="text-right mr-1">
                        <div className="text-xs font-semibold text-violet-300 tnum">{formatDwellMinutes(p.totalForegroundMinutes)}</div>
                        <div className="text-[10.5px] font-mono tnum text-muted">{fmtBytes((p.uploadBytes || 0) + (p.downloadBytes || 0))}</div>
                      </div>
                      <button type="button" disabled={busy} onClick={() => openModal(p)} title="编辑成员名称与包含设备"
                        className="p-1 rounded-md text-muted hover:text-primary hover:bg-surface2 cursor-pointer disabled:opacity-40">
                        <Pencil className="w-3.5 h-3.5" />
                      </button>
                      <button type="button" disabled={busy} onClick={() => setDissolveTarget(p)} title="解散该成员分组"
                        className="p-1 rounded-md text-muted hover:text-rose-300 hover:bg-surface2 cursor-pointer disabled:opacity-40">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  {(p.topApps || []).length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
                      {(p.topApps || []).slice(0, 4).map((a) => (
                        <span key={a.appName} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-surface2/80 text-secondary">
                          <span className={`w-1.5 h-1.5 rounded-full ${CATEGORY_COLORS[a.category] || 'bg-slate-400'}`} />
                          <span>{a.appName}</span>
                          <span className="font-mono tnum text-muted">{a.foregroundMinutes}m</span>
                        </span>
                      ))}
                    </div>
                  )}

                  {p.hourlySparkline && p.hourlySparkline.length > 0 && (
                    <div className="grid grid-cols-[repeat(24,minmax(0,1fr))] gap-px items-end h-4">
                      {p.hourlySparkline.map((v, hr) => (
                        <div key={hr}
                          className={`w-full rounded-t-[1px] ${v === 0 ? 'bg-surface2/70' : hr >= 1 && hr <= 5 ? 'bg-amber-400/80' : 'bg-violet-400/75'}`}
                          style={{ height: `${v > 0 ? Math.max(20, Math.round((v / sparkMax) * 100)) : 12}%` }} />
                      ))}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    {memberDevices.map((dev) => {
                      const card = deviceByIp.get(dev.deviceIp);
                      return (
                        <span key={dev.deviceIp}
                          className="inline-flex items-center rounded-lg bg-surface2/85 border border-subtle hover:border-violet-400/50 text-[11px] overflow-hidden transition-colors">
                          <button type="button" onClick={() => onOpenDeviceByIp(dev.deviceIp, dev.deviceName, dev.deviceRole)}
                            title={`打开 ${dev.deviceName || dev.deviceIp} (${dev.deviceIp}) 行为画像`}
                            className="inline-flex items-center gap-1.5 pl-2 pr-1.5 py-1 text-primary hover:text-violet-200 cursor-pointer">
                            <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dev.onlineNow ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                            <span className="max-w-[10rem] truncate font-medium">{dev.deviceName || dev.deviceIp}</span>
                          </button>
                          <button type="button" disabled={busy}
                            onClick={() => void onUnbindDevice(dev.deviceIp, card?.associatedIps)}
                            title={`将 ${dev.deviceName || dev.deviceIp} 移出「${p.personName}」（剩余不足 2 台将自动解散）`}
                            className="px-1.5 py-1 text-muted hover:text-rose-300 hover:bg-rose-500/10 border-l border-subtle/70 cursor-pointer disabled:opacity-40">
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </SectionCard>

      <ActionModal open={modalOpen} onClose={() => setModalOpen(false)}
        title={editingId ? '编辑同人多端分组' : '新建同人多端分组'}
        subtitle="选择属于同一成员的 2 台及以上独立终端，不影响各设备的分流、直连或 IP 漂移策略。"
        icon={<Users className="w-4 h-4 text-violet-400" />}
        onSubmit={(e) => void handleSubmit(e)}
        footer={
          <>
            <Button type="button" size="sm" variant="secondary" onClick={() => setModalOpen(false)}>取消</Button>
            <Button type="submit" size="sm" variant="primary" loading={busy} disabled={selectedIps.length < 2 || !personName.trim()}>
              {editingId ? '保存修改' : '创建分组'}
            </Button>
          </>
        }>
        <FormField label="成员名称" required hint="例如：老哥、妈妈、我的主力设备（1–32 字符）" error={formErr}>
          <input type="text" maxLength={32} value={personName} onChange={(e) => { setPersonName(e.target.value); setFormErr(null); }}
            placeholder="请输入成员名称..." className={FIELD_CLS} autoFocus />
        </FormField>
        <FormField label={`选择关联终端（已选 ${selectedIps.length} 台，至少 2 台）`} required>
          <div className="max-h-60 overflow-y-auto space-y-1.5 pr-1">
            {modalOptions.map((opt) => {
              const checked = selectedIps.includes(opt.ip);
              const inOtherGroup = Boolean(opt.personName && opt.personId !== editingId);
              return (
                <button key={opt.ip} type="button" onClick={() => toggleIp(opt.ip)}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-xl border text-left text-xs transition-colors cursor-pointer ${
                    checked ? 'bg-violet-500/15 border-violet-400/50 text-primary' : 'bg-surface1/75 border-subtle text-secondary hover:bg-surface2'
                  }`}>
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`w-4 h-4 rounded flex items-center justify-center border shrink-0 ${checked ? 'bg-violet-500 border-violet-400 text-white' : 'border-slate-600 bg-slate-950/70'}`}>
                      {checked && <Check className="w-3 h-3" />}
                    </span>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        {opt.onlineNow && <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" />}
                        <span className="font-medium text-primary truncate">{opt.name}</span>
                        {inOtherGroup && <Badge tone="warn">现属 {opt.personName}</Badge>}
                      </div>
                      <div className="text-[10.5px] font-mono text-muted truncate">{opt.ip}{opt.sub ? ` · ${opt.sub}` : ''}</div>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </FormField>
      </ActionModal>

      <ConfirmDialog open={Boolean(dissolveTarget)}
        title={dissolveTarget ? `解散成员分组「${dissolveTarget.personName}」` : '解散成员分组'}
        description="解散后各终端仍保留各自完整的历史行为画像、昵称与分流策略，仅解除同人多端聚合关系。"
        confirmText="确认解散" loading={busy}
        onConfirm={() => { if (!dissolveTarget) return; const id = dissolveTarget.personId; setDissolveTarget(null); void onDeletePerson(id); }}
        onCancel={() => setDissolveTarget(null)} />
    </>
  );
};

export interface ProfilePersonStripProps {
  profile: AuditDeviceProfile;
  devicesList: Array<{ deviceIp: string; deviceName?: string; deviceRole?: string }>;
  busy?: boolean;
  onJumpToDevice: (ip: string, fallbackName?: string, fallbackRole?: string) => void;
  onLinkDevices: (ipA: string, ipB: string, name?: string) => Promise<boolean>;
  onUnbindDevice: (deviceIp: string, associatedIps?: string[]) => Promise<void>;
}

export const ProfilePersonStrip: React.FC<ProfilePersonStripProps> = ({
  profile, devicesList, busy = false, onJumpToDevice, onLinkDevices, onUnbindDevice,
}) => {
  const [pickerOpen, setPickerOpen] = useState(false);
  const [targetIp, setTargetIp] = useState('');
  const [customName, setCustomName] = useState('');

  useEffect(() => { setPickerOpen(false); setTargetIp(''); setCustomName(''); }, [profile.deviceIp]);

  const excludeSet = useMemo(() => {
    const s = new Set<string>([profile.deviceIp.toLowerCase()]);
    for (const ip of profile.associatedIps || []) s.add(ip.toLowerCase());
    for (const peer of profile.person?.peers || []) s.add(peer.deviceIp.toLowerCase());
    return s;
  }, [profile.deviceIp, profile.associatedIps, profile.person?.peers]);

  const candidates = useMemo(
    () => devicesList.filter((d) => d.deviceIp && d.deviceIp !== '127.0.0.1' && !excludeSet.has(d.deviceIp.toLowerCase())),
    [devicesList, excludeSet],
  );

  if (!profile.person && profile.isNatSubRouter) return null;

  const handleLink = async () => {
    const picked = targetIp || candidates[0]?.deviceIp || '';
    if (!picked) return;
    if (await onLinkDevices(profile.deviceIp, picked, profile.person ? undefined : (customName.trim() || undefined))) {
      setPickerOpen(false); setTargetIp(''); setCustomName('');
    }
  };

  return (
    <div className="rounded-xl bg-violet-500/10 border border-violet-500/25 px-3 py-2 space-y-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          <Users className="w-3.5 h-3.5 text-violet-400 shrink-0" />
          {profile.person ? (
            <>
              <span className="font-semibold text-primary">归属人：</span>
              <Badge tone="accent" className="!bg-violet-500/20 !text-violet-200 !border-violet-400/35">{profile.person.personName}</Badge>
              {(profile.person.peers || []).map((peer) => (
                <button key={peer.deviceIp} type="button" onClick={() => onJumpToDevice(peer.deviceIp, peer.deviceName, peer.deviceRole)}
                  title={`切换到同人设备 ${peer.deviceName || peer.deviceIp} (${peer.deviceIp})`}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-surface1/85 hover:bg-surface2 border border-violet-400/30 hover:border-violet-400/60 text-primary transition-colors cursor-pointer">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${peer.onlineNow ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                  <span className="truncate max-w-[10rem]">{peer.deviceName || peer.deviceIp}</span>
                  <ArrowUpRight className="w-3 h-3 text-violet-300 shrink-0" />
                </button>
              ))}
            </>
          ) : (
            <span className="text-secondary"><strong className="text-primary">同人多端：</strong>尚未指定关联终端（不会合并 IP 与网络策略）</span>
          )}
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {candidates.length > 0 && (
            <Button size="xs" variant="secondary" disabled={busy} icon={<UserPlus className="w-3 h-3 text-violet-400" />}
              onClick={() => setPickerOpen((v) => !v)}>
              {profile.person ? '关联更多' : '指定为同一人'}
            </Button>
          )}
          {profile.person && (
            <Button size="xs" variant="ghost" disabled={busy} icon={<Unlink2 className="w-3 h-3 text-rose-300" />}
              onClick={() => void onUnbindDevice(profile.deviceIp, profile.associatedIps)} className="text-rose-300 hover:text-rose-200">
              解除归属
            </Button>
          )}
        </div>
      </div>

      {pickerOpen && candidates.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-violet-500/20">
          <select value={targetIp || candidates[0]?.deviceIp || ''} onChange={(e) => setTargetIp(e.target.value)}
            className={`${SELECT_CLS} !py-1 !text-xs !rounded-lg flex-1 min-w-[11rem]`}>
            {candidates.map((c) => (
              <option key={c.deviceIp} value={c.deviceIp}>
                {c.deviceName && c.deviceName !== c.deviceIp ? `${c.deviceName} (${c.deviceIp})` : c.deviceIp}
              </option>
            ))}
          </select>
          {!profile.person && (
            <input type="text" maxLength={32} value={customName} onChange={(e) => setCustomName(e.target.value)}
              placeholder="成员名（可选，留空自动命名）" className={`${FIELD_CLS} !py-1 !text-xs !rounded-lg sm:w-48`} />
          )}
          <div className="flex items-center gap-1.5 shrink-0">
            <Button size="xs" variant="primary" loading={busy} onClick={() => void handleLink()}>确认关联</Button>
            <Button size="xs" variant="ghost" disabled={busy} onClick={() => setPickerOpen(false)}>取消</Button>
          </div>
        </div>
      )}
    </div>
  );
};

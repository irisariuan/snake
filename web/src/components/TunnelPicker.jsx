import { useState } from 'react';
import { Badge, Button, Select, TunnelHealth } from './controls/index.js';
import { tx } from '../scripts/i18n.js';

/**
 * A policy's tunnels in failover order: the first healthy one carries the
 * traffic, the others are backups.
 *
 * props:
 *   value     string[]: tunnel ids in order
 *   onChange  (ids) => void
 *   options   [{ id, label, group, disabled, note }]: every tunnel that can be
 *             added; group names the <optgroup> ("Router WireGuard", ...)
 *   status    { [id]: health } from the daemon (may be missing)
 */
export default function TunnelPicker({ value = [], onChange, options = [], status = {} }) {
  const left = options.filter((o) => !value.includes(o.id));
  const [pick, setPick] = useState('');
  const chosen = left.some((o) => o.id === pick) ? pick : (left[0] || {}).id || '';
  const byId = Object.fromEntries(options.map((o) => [o.id, o]));
  const move = (i, to) => {
    const v = [...value];
    const [t] = v.splice(i, 1);
    v.splice(to, 0, t);
    onChange(v);
  };
  return (
    <div className="picker">
      <ol className="tun-order" aria-label={tx`Tunnels in failover order`}>
        {value.length === 0 ? <li className="muted small">{tx`Add at least one tunnel. Tunnels after the first are failover backups, in order.`}</li> : null}
        {value.map((t, i) => {
          const o = byId[t] || { label: t };
          return (
            <li key={t} className="tun-row">
              <div className="tw:flex tw:items-center tw:gap-2">
                <span className={'tun-role' + (i === 0 ? ' primary' : '')}>{i === 0 ? tx`Primary` : tx`Backup ${i}`}</span>
                <b className="tw:flex-1 tw:break-words">{o.label}</b>
                {o.disabled ? <Badge kind="warn" title={tx`Enable it under Exits → Tunnels`}>{tx`disabled`}</Badge> : <TunnelHealth status={status[t]} />}
              </div>
              <div className="tw:flex tw:justify-end tw:gap-1 tw:mt-1">
                <Button small aria-label={tx`Move ${t} up`} title={tx`Move up`} disabled={i === 0} onClick={() => move(i, i - 1)}>↑</Button>
                <Button small aria-label={tx`Move ${t} down`} title={tx`Move down`} disabled={i === value.length - 1} onClick={() => move(i, i + 1)}>↓</Button>
                <Button small aria-label={tx`Make ${t} the primary tunnel`} title={tx`Make it the primary tunnel`} disabled={i === 0} onClick={() => move(i, 0)}>{tx`⤒ Primary`}</Button>
                <Button small variant="danger" aria-label={tx`Remove ${t}`} title={tx`Remove`} onClick={() => onChange(value.filter((x) => x !== t))}>✕</Button>
              </div>
            </li>
          );
        })}
      </ol>
      {left.length ? (
        <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-1.5 tw:mt-1.5">
          <Select
            value={chosen}
            onChange={setPick}
            label={tx`Tunnel to add`}
            options={left.map((o) => ({ value: o.id, label: o.label + (o.note ? ' (' + o.note + ')' : ''), group: o.group }))}
          />
          <Button onClick={() => chosen && onChange([...value, chosen])}>{value.length ? tx`Add backup` : tx`Add tunnel`}</Button>
        </div>
      ) : <div className="small muted tw:mt-1.5">{tx`Every tunnel is in the list.`}</div>}
    </div>
  );
}

import { useState } from 'react';
import { Checkbox, FilterChips, SearchBox, SelectionToolbar } from './controls/index.js';
import { tx } from '../scripts/i18n.js';

/**
 * Chooses any number of items from a list, with search and bulk actions
 * (no Ctrl/Cmd-click).
 *
 * props:
 *   items     [{ id, label, detail }]
 *   value     string[]: chosen ids
 *   onChange  (ids) => void
 *   empty     text when there are no items
 *   label     accessible name of the list
 */
export default function ChecklistPicker({ items = [], value = [], onChange, empty = tx`Nothing to choose from.`, label = tx`Items` }) {
  const [q, setQ] = useState('');
  const [show, setShow] = useState('all');
  if (!items.length) return <div className="small muted">{empty}</div>;
  const on = new Set(value);
  const needle = q.trim().toLowerCase();
  const visible = items.filter((it) => {
    if (show === 'on' && !on.has(it.id)) return false;
    if (show === 'off' && on.has(it.id)) return false;
    return !needle || (it.label + ' ' + (it.detail || '')).toLowerCase().includes(needle);
  });
  const update = (fn) => {
    const s = new Set(value);
    fn(s);
    onChange(items.map((it) => it.id).filter((id) => s.has(id))); // keep list order
  };
  const ids = visible.map((it) => it.id);
  return (
    <div className="picker">
      {items.length > 5 ? (
        <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-2 tw:mb-1.5">
          <SearchBox value={q} onChange={setQ} label={tx`Search ${label}`} />
          <FilterChips value={show} onChange={setShow} options={[
            { id: 'all', label: tx`All`, count: items.length },
            { id: 'on', label: tx`Selected`, count: value.length },
            { id: 'off', label: tx`Not selected`, count: items.length - value.length },
          ]} />
        </div>
      ) : null}
      <SelectionToolbar
        scope={visible.length !== items.length ? tx`acts on the ${visible.length} shown` : tx`${value.length} of ${items.length} selected`}
        actions={[
          { label: tx`Select all`, onClick: () => update((s) => ids.forEach((id) => s.add(id))), disabled: ids.every((id) => on.has(id)) },
          { label: tx`Clear##selection`, onClick: () => update((s) => ids.forEach((id) => s.delete(id))), disabled: !ids.some((id) => on.has(id)) },
          { label: tx`Invert`, onClick: () => update((s) => ids.forEach((id) => (s.has(id) ? s.delete(id) : s.add(id)))), disabled: !ids.length },
        ]}
      />
      <div className="pick-list" role="group" aria-label={label}>
        {visible.length === 0 ? <div className="small muted tw:p-2">{tx`Nothing matches.`}</div> : null}
        {visible.map((it) => (
          <label key={it.id} className={'pick-row' + (on.has(it.id) ? ' st-include' : '')}>
            <Checkbox checked={on.has(it.id)} onChange={(v) => update((s) => (v ? s.add(it.id) : s.delete(it.id)))} />
            <span className="tw:min-w-0 tw:flex-1"><b>{it.label}</b> {it.detail ? <span className="small muted">{it.detail}</span> : null}</span>
          </label>
        ))}
      </div>
    </div>
  );
}

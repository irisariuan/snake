import { useEffect, useRef } from 'react';
import { select } from '../../scripts/controls.js';
import { el } from '../../scripts/dom.js';

/**
 * The app's dropdown (src/scripts/controls.js) as a component. options:
 * [{ value, label, disabled, group }]; onChange receives the new value.
 */
export default function Select({ value, onChange, options, label, id }) {
  const host = useRef(null);
  const ctl = useRef(null);
  const changed = useRef(onChange);
  changed.current = onChange;
  // What the list holds; the control is rebuilt only when it changes.
  const key = JSON.stringify(options.map((o) => [o.value, o.label, !!o.disabled, o.group || '']));
  useEffect(() => {
    const groups = new Map();
    const nodes = [];
    options.forEach((o) => {
      const opt = el('option', { value: o.value, disabled: !!o.disabled }, o.label);
      if (!o.group) { nodes.push(opt); return; }
      if (!groups.has(o.group)) { groups.set(o.group, el('optgroup', { label: o.group })); nodes.push(groups.get(o.group)); }
      groups.get(o.group).appendChild(opt);
    });
    const b = select({ id, 'aria-label': label, value, onchange: (e) => changed.current(e.target.value) }, nodes);
    ctl.current = b;
    host.current.replaceChildren(b);
    return () => { b.closeList(); ctl.current = null; };
  }, [key, label, id]);
  useEffect(() => { if (ctl.current && ctl.current.value !== String(value)) ctl.current.value = value; }, [value, key]);
  return <span ref={host} className="tw:inline-flex tw:max-w-full tw:min-w-0" />;
}

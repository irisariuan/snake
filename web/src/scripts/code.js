// Code with colours: JavaScript, JSON, HTML, CSS and the like. The daemon says
// which letters get one (snake-core, shared/paint): this page reads none of
// these languages itself. A part is [from, length, kind], in UTF-16 units.
import { el } from './dom.js';
import { textArea } from './controls.js';
import { coloursFor } from './hiss.js';

export const SCRIPT = 'text/javascript';
const KINDS = ['key', 'string', 'number', 'word', 'comment', 'tag', 'call'];

/** The parts of an answer, as far as they fit the text, each after the one before. */
export function fitting(parts, length) {
  let at = 0;
  return (parts || []).filter((p) => p.start >= at && p.len > 0 && p.start + p.len <= length && (at = p.start + p.len)).map((p) => [p.start, p.len, p.kind]);
}

/** The parts of a text for each of its lines. One that goes over several is in all of them. */
export function byLine(lines, parts) {
  let start = 0, i = 0;
  return lines.map((l) => {
    const end = start + l.length, out = [];
    while (i < parts.length && parts[i][0] + parts[i][1] <= start) i++;
    for (let j = i; j < parts.length && parts[j][0] < end; j++) {
      const from = Math.max(parts[j][0], start), to = Math.min(parts[j][0] + parts[j][1], end);
      if (to > from) out.push([from - start, to - from, parts[j][2]]);
    }
    start = end + 1;
    return out;
  });
}

/** A text as nodes: nothing in it is HTML. */
export function coloured(text, parts) {
  const out = [];
  let at = 0;
  const plain = (to) => { if (to > at) out.push(text.slice(at, to)); };
  for (const [from, len, kind] of parts) {
    if (!KINDS.includes(kind)) continue;
    plain(from);
    out.push(el('span', { class: 'c-' + kind }, text.slice(from, from + len)));
    at = from + len;
  }
  plain(text.length);
  return out;
}

/** The content type of a body, for its colours, from its headers ("Name: value"); '': not known. */
export function typeOf(headers, format) {
  const h = (headers || []).find((l) => /^\s*content-type\s*:/i.test(l)), type = h ? h.slice(h.indexOf(':') + 1).trim() : '';
  // The text that stands for Protobuf has the strings and numbers of JSON.
  return format === 'protobuf' || /^[^;]*(protobuf|grpc)/i.test(type) ? 'application/json' : type;
}

/** Asks for the colours of a text; null when there is no answer. */
export function askColours(api, text, type) {
  return api('POST', '/api/colours', { text, type }).then((r) => fitting(r.parts, text.length), () => null);
}

/**
 * A box to write code in, with line numbers, colours and the line of an error
 * marked. o: { api, label, height, type(): as in a Content-Type header or null
 * when it is no code now, onChange, onSave, tabs: Tab types two spaces }.
 */
export function codeBox(value, o) {
  const gutter = el('div', { class: 'redit-gut' }), marks = el('pre', { class: 'redit-hl', 'aria-hidden': 'true' });
  const ta = textArea({ class: 'redit-ta', spellcheck: 'false', wrap: 'off', autocapitalize: 'off', autocomplete: 'off', 'aria-label': o.label });
  let bad = 0, given = value, timer = 0, turn = 0;
  // The newest answer: the lines it is for, their colours and the type.
  let read = null;
  // A text box writes every line end as \n: code that nobody changed stays as it was.
  const get = () => (ta.value === given.replace(/\r\n?/g, '\n') ? given : ta.value);
  const scroll = () => { marks.scrollTop = ta.scrollTop; marks.scrollLeft = ta.scrollLeft; gutter.scrollTop = ta.scrollTop; };
  function paint() {
    const lines = ta.value.split('\n'), colours = coloursFor(lines, read);
    marks.replaceChildren(...lines.map((l, i) => el('div', { class: i + 1 === bad ? 'l-err' : null }, l ? coloured(l, colours[i]) : ' ')), el('div', null, ' '));
    gutter.replaceChildren(...lines.map((l, i) => el('div', { class: i + 1 === bad ? 'g-err' : null }, String(i + 1))), el('div', null, ' '));
    scroll();
  }
  // Asks once nothing was typed for a moment. Without an answer the colours stay.
  function recolour(wait) {
    clearTimeout(timer);
    const mine = ++turn;
    timer = setTimeout(() => {
      const text = ta.value, type = o.type();
      (type === null || !text ? Promise.resolve([]) : askColours(o.api, text, type)).then((parts) => {
        if (!parts || mine !== turn) return;
        const lines = text.split('\n');
        read = { lines, colours: byLine(lines, parts) };
        paint();
      });
    }, wait);
  }
  function changed() { paint(); recolour(150); if (o.onChange) o.onChange(); }
  ta.value = value;
  ta.addEventListener('input', () => { bad = 0; changed(); });
  ta.addEventListener('scroll', scroll);
  ta.addEventListener('keydown', (e) => {
    if (o.onSave && (e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); o.onSave(); }
    if (o.tabs && e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey) { e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end'); changed(); }
  });
  paint();
  recolour(0);
  return { el: el('div', { class: 'redit', style: 'height:' + o.height + 'px' }, gutter, marks, ta), get, recolour: () => recolour(150),
    set: (v) => { given = ta.value = v; bad = 0; changed(); }, bad: (n) => { if (n !== bad) { bad = n; paint(); } } };
}

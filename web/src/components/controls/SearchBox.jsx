/** A filter field with a clear button; Escape clears it too. */
import { tx } from '../../scripts/i18n.js';

export default function SearchBox({ value, onChange, placeholder = tx`Search`, label = tx`Search` }) {
  return (
    <span className="tw:relative tw:inline-flex tw:items-center tw:flex-1 tw:min-w-[160px]">
      <input
        type="text"
        className="in tw:w-full tw:pr-6"
        value={value}
        placeholder={placeholder}
        aria-label={label}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Escape' && value) { e.preventDefault(); onChange(''); } }}
      />
      {value ? (
        <button type="button" className="clear-x" aria-label={tx`Clear search`} title={tx`Clear (Esc)`} onClick={() => onChange('')}>×</button>
      ) : null}
    </span>
  );
}

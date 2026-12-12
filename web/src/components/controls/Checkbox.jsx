/** A tick box in the UI's style (switch: drawn as an on/off switch). onChange receives true or false. */
export default function Checkbox({ checked, onChange, switch: asSwitch = false, className = '', ...props }) {
  return (
    <input
      type="checkbox"
      role={asSwitch ? 'switch' : undefined}
      className={[asSwitch ? 'sw' : 'cb', className].filter(Boolean).join(' ')}
      checked={!!checked}
      onChange={(e) => onChange(e.target.checked)}
      {...props}
    />
  );
}

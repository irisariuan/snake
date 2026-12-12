/** A one-line text field in the UI's style. onChange receives the text. */
export default function TextInput({ value, onChange, className = '', ...props }) {
  return <input type="text" className={['in', className].filter(Boolean).join(' ')} value={value} onChange={(e) => onChange(e.target.value)} {...props} />;
}

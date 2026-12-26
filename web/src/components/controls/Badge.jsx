/** A small status pill. kind: '' | 'ok' | 'warn' | 'bad' | 'info'. */
import { tx } from '../../scripts/i18n.js';

export default function Badge({ kind = '', title, children }) {
  return <span className={'badge' + (kind ? ' b-' + kind : '')} title={title}>{children}</span>;
}

/** A tunnel's health from the daemon's status (the same wording as on the Overview page). */
export function TunnelHealth({ status }) {
  if (!status) return <Badge title={tx`Snake has not checked this tunnel yet`}>{tx`not monitored yet`}</Badge>;
  if (status.healthy) return <Badge kind="ok">{tx`healthy`}</Badge>;
  if (!status.exists) return <Badge kind="bad">{tx`missing`}</Badge>;
  return <Badge kind="bad">{status.reason || tx`unhealthy`}</Badge>;
}

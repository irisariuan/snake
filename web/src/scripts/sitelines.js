import { isHiss, openedByHiss, opensInHiss } from './hiss.js';

// What the lines of a list of intercepted sites open, as sitelist of
// snake-hiss reads them.

export const QUOTED = '"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\'';
const SITE_OPTION = new RegExp('^(?:=\\s*(?:' + QUOTED + ')|\\\\.|[^\\]])');
// siteHead is a command with its options and the colon; '' if there is none.
export function siteHead(t) {
  var m = /^(?:drop|record|replace|remove|append|header|rewrite|slow|extension|fake)\s*([:[])/i.exec(t), n = m ? m[0].length : 0, o;
  if (!m || m[1] === ':') return t.slice(0, n);
  while ((o = SITE_OPTION.exec(t.slice(n)))) n += o[0].length;
  o = /^\]\s*:/.exec(t.slice(n));
  return o ? t.slice(0, n + o[0].length) : '';
}

// star is '*' or '**' when the line, trimmed, is for that and not for a site.
function star(d) {
  const m = /^\s*(\*\*?)\s*(?:[/;#]|$)/.exec(d.slice(siteHead(d).length));
  return m ? m[1] : '';
}

/** The lines of a list that open sites. A command for * opens none, one for **
 *  every site. */
export function openedSites(list) {
  if (isHiss(list)) return openedByHiss(list);
  return list.map((d) => d.trim()).filter((d) => d && !/^[#!]/.test(d) && !(siteHead(d) && star(d) === '*'));
}

/** What a list opens: every site, the sites that the policy's rules name, and
 *  how many lines open and leave out some. Without a policy * is every site. */
export function opens(list, ofPolicy) {
  if (isHiss(list)) return opensInHiss(list);
  const sites = openedSites(list), has = (s) => sites.some((d) => star(d) === s);
  return {
    every: has('**') || (!ofPolicy && has('*')),
    named: !!ofPolicy && has('*'),
    count: sites.length,
    out: list.filter((d) => d.trim().startsWith('!')).length,
  };
}

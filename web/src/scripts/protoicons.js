// The snakey protocol icons (src/assets/protocols, the same files as the
// apps' snake-app/assets/protocols). They are drawn in the colour of the
// text beside them (.proto-ic path { fill: currentColor } in global.css),
// so they follow the theme. The name is always written beside an icon,
// so the icon is hidden from screen readers and its <title> is left out
// (it would add the name to the text a second time).
import mamba from '../assets/protocols/mamba.svg?raw';
import krait from '../assets/protocols/krait.svg?raw';
import cobra from '../assets/protocols/cobra.svg?raw';
import viper from '../assets/protocols/viper.svg?raw';
import boa from '../assets/protocols/boa.svg?raw';

// By the names in a tunnel's settings and in the status ("quic" is Viper, "ws" is Boa).
var SVG = { mamba: mamba, krait: krait, cobra: cobra, quic: viper, viper: viper, ws: boa, boa: boa };

export function hasProtoIcon(key) { return !!SVG[String(key || '').toLowerCase()]; }

export function protoIcon(key) {
  var svg = SVG[String(key || '').toLowerCase()];
  if (!svg) return null;
  var span = document.createElement('span');
  span.className = 'proto-ic';
  span.setAttribute('aria-hidden', 'true');
  // Without the whitespace between tags, which would count as text.
  span.innerHTML = svg.replace(/>\s+</g, '><').trim();
  var title = span.querySelector('title');
  if (title) title.remove();
  return span;
}

import './styles.css';
import { mountDowngradeWireChallenge } from './student-challenge';
import { mount } from './ui/dom';
import {
  failOpenPanel,
  historicalPanel,
  introPanel,
  policyPanel,
  scopePanel,
  sentinelPanel,
  stripPanel,
} from './ui/panels';

const app = document.getElementById('app');
if (!app) throw new Error('missing #app mount point');

const main = document.createElement('main');
main.className = 'lab-main';
mount(
  main,
  introPanel(),
  stripPanel(),
  policyPanel(),
  sentinelPanel(),
  failOpenPanel(),
  historicalPanel(),
  scopePanel(),
);
app.append(main);

const challenge = document.getElementById('challenge');
if (challenge) {
  mountDowngradeWireChallenge(challenge);
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
  // The exhibits above are drawn by this script and push the Challenge down, so go there again.
  if (/^#(challenge$|share=)/.test(location.hash)) challenge.scrollIntoView({ block: 'start' });
}

// The exhibit strip: a link to every exhibit and the Challenge. The panels did not exist when the browser read a
// link such as #policy, so go to the panel now; and mark the link of the part being read.
const stripLinks = [...document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item')];
const stripTargets = stripLinks.map((link) => document.getElementById(link.hash.slice(1)));
const linked = stripTargets.find((target) => target && target !== challenge && `#${target.id}` === location.hash);
linked?.scrollIntoView({ block: 'start' });
const markCurrent = (): void => {
  // A part is current from the moment its top reaches the line just under the sticky top bar. Above the first
  // exhibit, where the strip itself is in view, the mark stays on the part that was read last.
  let current = -1;
  stripTargets.forEach((target, i) => {
    if (target && target.getBoundingClientRect().top <= 100) current = i;
  });
  if (current < 0) return;
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
};
markCurrent();
window.addEventListener('scroll', markCurrent, { passive: true });

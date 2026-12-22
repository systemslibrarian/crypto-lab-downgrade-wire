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

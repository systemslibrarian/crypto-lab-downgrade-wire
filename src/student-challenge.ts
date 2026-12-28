import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import stripOfferSolution from '../python/solutions/strip_offer.py?raw';
import stripOfferStarter from '../python/starters/strip_offer.py?raw';
import { INFO_LIMIT, createStripOfferChallenge } from './challenge/strip-offer';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const API_HINT =
  'def build_input(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "client_hello", the message that the client sent, as bytes.';

export const stripOffer: StudentExercise<Uint8Array> = {
  id: 'strip-offer',
  label: 'Make the server choose x25519',
  description:
    'A handshake is the exchange of messages that starts a TLS connection, and the ClientHello is its first message. It lists the groups that the client supports, with its favourite first. A group is one way to agree on a key. This client offers X25519MLKEM768, the strong group, which is made to resist a future quantum computer too, and x25519, the weaker group. For each group the message also carries a public key, called a key share. You change this message before the server reads it.',
  inputHint:
    'Return the whole message for the server as bytes. The starter has read_hello, which splits the message, and write_hello, which puts it together and writes all the lengths.',
  apiHint: API_HINT,
  metric: {
    kind: 'build',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the server chooses x25519, both ends compute the same key, and the same message fails when transcript binding is on. The result is about this lab’s model of the negotiation. It does not mean that TLS 1.3 can be downgraded this way: with its transcript binding, the same change is caught.',
  },
  card: {
    construction:
      'This is the lab’s own handshake without transcript binding. Client and server agree on a key, but nobody checks that both saw the same ClientHello. The better version is the same handshake with transcript binding, as in TLS 1.3. There the server sends Finished, a check value over every byte of the messages so far. The client computes this value itself from the messages that it knows, and aborts the handshake when the two differ.',
    game:
      'Client and server both support X25519MLKEM768 and x25519. You receive the message that the client sent, and you return the message that the server reads. Both ends must agree on x25519. Then the handshake runs again with the same message and with transcript binding. This time it must abort.',
    budget: `Reading the client’s message is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'The server takes the first group in the list that it supports. Before you run anything, write down which parts of the message you must change, and which part must stay exactly as it is.',
    notes: [
      'Hint: in the panel “Break it yourself: strip the offer”, press “Play the downgrade”. Then choose “TLS 1.3 (transcript-bound)”, press “Run handshake” and open “Show the Finished MAC”. It names the two parts of the ClientHello that the attacker deleted. That panel calls the list of groups supported_groups. Your program stays here while you look.',
      'The server refuses a message with a key share for a group that is not in the list, or with key shares in another order than the list.',
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC9846', label: 'RFC 9846 (TLS 1.3): the group list in 4.3.7, key shares in 4.3.8, Finished in 4.5.3' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: stripOfferStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: stripOfferSolution,
    title: 'Remove the strong group in both places',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program removes X25519MLKEM768 from the list and removes its key share. Now x25519 is the first group that the server supports. The client’s own x25519 key share is unchanged, so both ends compute the same key, and without transcript binding nobody notices. With transcript binding, the server computes its Finished over the short message, and the client checks it against the long message that it sent. The two values differ, so the client aborts.',
  },
  createGame: () => createStripOfferChallenge(),
};

export function mountDowngradeWireChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [stripOffer],
    kind: 'Build',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Change one message on its way to the server, so that both ends agree on x25519 although both support X25519MLKEM768.',
    intro:
      'The panel “Break it yourself: strip the offer” plays this attack for you. Here you write it yourself as a small Python program, and you measure how often it works. Your program receives the ClientHello that the client sent, as real bytes, and returns the ClientHello that the server will read. Client and server are two objects inside this page. Nothing is sent over a network.',
    rules:
      'Every game makes new keys and new random values. You win a game when the server chooses x25519, both ends compute the same key, and the same message makes the handshake abort when TLS 1.3 transcript binding is on. A message that the server refuses is a loss, and the result names the problem. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new message. Your Python runs inside this page. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows the message that your program received, and what the two ends did with the message that it returned.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. Read which group the server chose, and why.',
        'Remove X25519MLKEM768 from the list only. Read why the server refuses the message.',
        'Remove its key share as well, and win the game.',
        'Win once more without removing anything. Change only the order.',
        'With transcript binding on, the client notices your change every time, although the server finds no mistake in your message. Explain why.',
      ],
      handIn: 'Hand in your program, the exported results and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'downgrade-wire-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'downgrade-wire-challenge.json',
    onMount: (mounted) => {
      // The shared panel gives the box with the printed text the same name as the section around
      // it. A screen reader would list two equal regions, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
      // The shared quick reference writes build_input() without its argument.
      for (const code of mounted.querySelectorAll('#student-python-reference code')) {
        if (code.textContent === 'build_input()') code.textContent = 'build_input(oracle)';
      }
    },
  });
}

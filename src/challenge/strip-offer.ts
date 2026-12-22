/**
 * Challenge game: change a ClientHello on its way to the server, so that both ends agree
 * on x25519 although both support X25519MLKEM768.
 *
 * Every game makes a new ClientHello with real key shares. The student returns the bytes
 * that the server will read. The lab's own X25519, key schedule and Finished code then
 * plays the handshake twice: without transcript binding, and with it. Only the message
 * frame, the reader and the choice of a group are written here, because
 * negotiation/handshake.ts keeps its own to itself and takes a list instead of bytes.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { generateMLKEMKeyPair } from '../kex/mlkem768';
import { generateX25519KeyPair, x25519SharedSecret, type X25519KeyPair } from '../kex/x25519';
import { bytesEqual, concatBytes, u16 } from '../negotiation/bytes';
import { GROUPS, encodeKeyShareEntry, encodeSupportedGroups } from '../negotiation/groups';
import { deriveFinishedKey, deriveHandshakeSecrets, finishedMac } from '../negotiation/transcript';

/** `oracle.info()` is free and always returns the same message within one game. */
export const INFO_LIMIT = 8;
/** The longest message that a student may return. The client's own message has 1,298 bytes. */
export const MAX_HELLO_BYTES = 4096;

/** The groups of this game, as in the strip exhibit. Client and server support both. */
export type OfferedGroup = 'X25519MLKEM768' | 'x25519';
export const CLIENT_OFFER: readonly OfferedGroup[] = ['X25519MLKEM768', 'x25519'];
export const SERVER_SUPPORTED: readonly OfferedGroup[] = ['X25519MLKEM768', 'x25519'];
/** The group that the student wants both ends to agree on. */
export const TARGET: OfferedGroup = 'x25519';

/** Bytes in a client's key share: ML-KEM-768 key and X25519 key, or an X25519 key alone. */
export const SHARE_BYTES: Readonly<Record<OfferedGroup, number>> = { X25519MLKEM768: 1184 + 32, x25519: 32 };

const CLIENT_HELLO = 1;
const SERVER_HELLO = 2;
const RANDOM_BYTES = 32;
/** One type byte and three length bytes stand in front of every handshake message. */
const HEADER_BYTES = 4;

/** One client and one server, before the server has read anything. */
export interface Connection {
  /** The message exactly as the client sent it. */
  readonly clientHello: Uint8Array;
  /** The key pair behind the client's x25519 key share. */
  readonly clientKey: X25519KeyPair;
  readonly serverKey: X25519KeyPair;
  readonly serverRandom: Uint8Array;
}

/** What the server finds in a ClientHello. */
export interface Offer {
  readonly groups: readonly number[];
  readonly shares: ReadonlyMap<number, Uint8Array>;
}

export interface HelloEvaluation {
  /** Why the server refuses the message, or null when it accepts it. */
  readonly problem: string | null;
  readonly offer: Offer | null;
  /** The group that the server chooses, or null when the list has none that it supports. */
  readonly chosen: OfferedGroup | null;
  /**
   * Client and server compute the same X25519 key, so the handshake completes when the
   * transcript is not bound. Null when the handshake does not get this far.
   */
  readonly sameKey: boolean | null;
  /** With transcript binding, the client refuses the server's Finished. Null as above. */
  readonly boundAborts: boolean | null;
  readonly won: boolean;
}

const randomBytes = (length: number): Uint8Array =>
  globalThis.crypto.getRandomValues(new Uint8Array(length));

/** type, length in three bytes, body: the same frame as in negotiation/handshake.ts. */
function frame(type: number, body: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([type, body.length >> 16]), u16(body.length & 0xffff), body);
}

/** New keys and random values for both ends, and the ClientHello that belongs to them. */
export async function newConnection(offer: readonly OfferedGroup[] = CLIENT_OFFER): Promise<Connection> {
  const clientKey = await generateX25519KeyPair();
  const hybridKey = concatBytes(
    (await generateMLKEMKeyPair()).publicKey,
    (await generateX25519KeyPair()).publicKeyRaw,
  );
  const keys: Record<OfferedGroup, Uint8Array> = { X25519MLKEM768: hybridKey, x25519: clientKey.publicKeyRaw };
  const body = concatBytes(
    randomBytes(RANDOM_BYTES),
    encodeSupportedGroups([...offer]),
    ...offer.map((group) => encodeKeyShareEntry(group, keys[group])),
  );
  return {
    clientHello: frame(CLIENT_HELLO, body),
    clientKey,
    serverKey: await generateX25519KeyPair(),
    serverRandom: randomBytes(RANDOM_BYTES),
  };
}

/** The name that the page uses, or the number for a group that this lab does not know. */
export function groupName(codepoint: number): string {
  const known = Object.values(GROUPS).find((group) => group.codepoint === codepoint);
  return known?.label ?? `group 0x${codepoint.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * Read a ClientHello as a strict server does (RFC 9846, sections 4.3.7 and 4.3.8).
 * A message that breaks a rule gives a text that names the first problem.
 */
export function readClientHello(message: Uint8Array): Offer | string {
  const number = (at: number): number => message[at] * 256 + message[at + 1];
  if (message.length < HEADER_BYTES || message[0] !== CLIENT_HELLO) {
    return 'A ClientHello starts with the byte 01 and three bytes for its length.';
  }
  const [stated, follow] = [message[1] * 65536 + number(2), message.length - HEADER_BYTES];
  if (stated !== follow) {
    return `Its length field says ${stated} bytes, but ${follow} bytes follow that field.`;
  }

  const listStart = HEADER_BYTES + RANDOM_BYTES + 2;
  const listEnd = message.length < listStart ? Infinity : listStart + number(listStart - 2);
  if (listEnd > message.length) return 'It ends before the list of groups is complete.';
  if ((listEnd - listStart) % 2 !== 0) {
    return 'The length of the list of groups is an odd number, but every group takes 2 bytes.';
  }
  const groups: number[] = [];
  for (let at = listStart; at < listEnd; at += 2) {
    if (groups.includes(number(at))) return `The list names ${groupName(number(at))} twice.`;
    groups.push(number(at));
  }

  const shares = new Map<number, Uint8Array>();
  let lastPlace = -1;
  for (let at = listEnd; at < message.length;) {
    const end = at + 4 > message.length ? Infinity : at + 4 + number(at + 2);
    if (end > message.length) return 'It ends before the last key share is complete.';
    const [group, key] = [number(at), message.slice(at + 4, end)];
    const place = groups.indexOf(group);
    if (place < 0) {
      return `It has a key share for ${groupName(group)}, but its list does not name this group.`;
    }
    if (place <= lastPlace) {
      return 'The key shares must have the same order as the list, with at most one for each group.';
    }
    const needed = CLIENT_OFFER.find((id) => GROUPS[id].codepoint === group);
    if (needed && key.length !== SHARE_BYTES[needed]) {
      return `Its key share for ${needed} has ${key.length} bytes, but it needs ${SHARE_BYTES[needed]}.`;
    }
    shares.set(group, key);
    lastPlace = place;
    at = end;
  }
  return { groups, shares };
}

/** The server takes the first group in the received list that it supports. */
export function chooseGroup(groups: readonly number[]): OfferedGroup | null {
  for (const codepoint of groups) {
    const match = SERVER_SUPPORTED.find((id) => GROUPS[id].codepoint === codepoint);
    if (match) return match;
  }
  return null;
}

/** The server's Finished for one end's key and one end's view of the messages. */
export function serverFinished(sharedKey: Uint8Array, view: Uint8Array[]): Uint8Array {
  const secrets = deriveHandshakeSecrets(sharedKey, view);
  return finishedMac(deriveFinishedKey(secrets.serverHandshakeTrafficSecret), view);
}

/** Some 32-byte values are not usable as a public key. X25519 then gives no key at all. */
async function serverSharedKey(connection: Connection, share: Uint8Array): Promise<Uint8Array | null> {
  try {
    return await x25519SharedSecret(connection.serverKey.privateKey, share);
  } catch {
    return null;
  }
}

/** Let the server read the changed message, and state each win condition separately. */
export async function evaluateHello(received: Uint8Array, connection: Connection): Promise<HelloEvaluation> {
  const offer = readClientHello(received);
  const stopped = { problem: null, chosen: null, sameKey: null, boundAborts: null, won: false };
  if (typeof offer === 'string') return { ...stopped, offer: null, problem: offer };

  const chosen = chooseGroup(offer.groups);
  const share = offer.shares.get(GROUPS[TARGET].codepoint);
  if (chosen !== TARGET || !share) return { ...stopped, offer, chosen };

  const serverKey = await serverSharedKey(connection, share);
  const clientKey = await x25519SharedSecret(connection.clientKey.privateKey, connection.serverKey.publicKeyRaw);
  if (!serverKey || !bytesEqual(serverKey, clientKey)) return { ...stopped, offer, chosen, sameKey: false };

  const serverHello = frame(SERVER_HELLO, concatBytes(connection.serverRandom, u16(GROUPS[chosen].codepoint)));
  const sent = serverFinished(serverKey, [received, serverHello]);
  const expected = serverFinished(clientKey, [connection.clientHello, serverHello]);
  const boundAborts = !bytesEqual(sent, expected);
  return { ...stopped, offer, chosen, sameKey: true, boundAborts, won: boundAborts };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainHello(result: HelloEvaluation): { readonly title: string; readonly detail: string } {
  if (result.problem !== null) {
    return { title: 'The server refused this message', detail: result.problem };
  }
  if (result.chosen === null) {
    return {
      title: 'No shared group',
      detail: `The server supports ${SERVER_SUPPORTED.join(' and ')}, and your list names neither of them. The connection fails, so there is no downgrade.`,
    };
  }
  if (result.chosen !== TARGET) {
    return {
      title: `The server chose ${result.chosen}`,
      detail: `The server takes the first group in the list that it supports. In your message that is still ${result.chosen}.`,
    };
  }
  if (result.sameKey === null) {
    return {
      title: `No key share for ${TARGET}`,
      detail: `The server chose ${TARGET}, but your message has no key share for it, so it cannot compute a key. A real TLS 1.3 server would now ask the client for one, but this game ends here.`,
    };
  }
  if (!result.sameKey) {
    return {
      title: 'The two ends have different keys',
      detail: `The server chose ${TARGET}, but the key share in your message is not the one that the client sent. The two ends do not get the same key, so the connection does not work.`,
    };
  }
  if (!result.boundAborts) {
    return {
      title: 'The bound handshake completed too',
      detail: 'The server read exactly the bytes that the client sent, so its Finished is right. Nothing was changed on the way.',
    };
  }
  return {
    title: `Downgraded to ${TARGET}`,
    detail: `Without transcript binding, the handshake completed on ${TARGET}. With transcript binding, the same message made the server’s Finished wrong for the client, and the handshake aborted.`,
  };
}

function readAnswer(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error('build_input(oracle) must return the message for the server as bytes. The function write_hello in the starter gives you bytes.');
  }
  if (raw.length > MAX_HELLO_BYTES) {
    throw new Error(`build_input(oracle) may return at most ${MAX_HELLO_BYTES} bytes, but it returned ${raw.length}.`);
  }
  return raw;
}

export interface StripOfferOptions {
  /** A fixed connection for tests. Real games always make a new one. */
  readonly connection?: Connection;
}

/** One fresh game for the browser Challenge. */
export async function createStripOfferChallenge(options: StripOfferOptions = {}): Promise<StudentGame<Uint8Array>> {
  const connection = options.connection ?? await newConnection();

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { client_hello: connection.clientHello.slice() };
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer: Uint8Array): Promise<KitJudgement> {
      const result = await evaluateHello(answer, connection);
      return {
        won: result.won,
        ...explainHello(result),
        record: {
          exercise: 'strip-offer',
          client_hello_bytes: connection.clientHello.length,
          returned_bytes: answer.length,
          groups_the_server_read: result.offer ? result.offer.groups.slice(0, 16).map(groupName) : null,
          key_shares_the_server_read: result.offer ? [...result.offer.shares.keys()].slice(0, 16).map(groupName) : null,
          server_chose: result.chosen,
          same_key_without_binding: result.sameKey,
          aborts_with_binding: result.boundAborts,
        },
      };
    },
  });
}

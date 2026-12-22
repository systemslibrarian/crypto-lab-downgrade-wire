import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/strip-offer.json';
import { x25519SharedSecret, type X25519KeyPair } from '../kex/x25519';
import { bytesEqual, concatBytes, hexToBytes, toHex } from '../negotiation/bytes';
import { GROUPS, encodeKeyShareEntry, encodeSupportedGroups, type GroupId } from '../negotiation/groups';
import { runHandshake } from '../negotiation/handshake';
import { deriveFinishedKey, deriveHandshakeSecrets, finishedMac } from '../negotiation/transcript';
import {
  CLIENT_OFFER,
  INFO_LIMIT,
  MAX_HELLO_BYTES,
  SERVER_SUPPORTED,
  SHARE_BYTES,
  TARGET,
  chooseGroup,
  createStripOfferChallenge,
  evaluateHello,
  explainHello,
  groupName,
  newConnection,
  readClientHello,
  serverFinished,
  type Connection,
  type OfferedGroup,
} from './strip-offer';

interface FixtureAnswer {
  note: string;
  message: string;
  title: string;
  won: boolean;
  chosen: string | null;
  same_key: boolean | null;
  bound_aborts: boolean | null;
  client_hello?: string;
  server_finished?: string;
  client_expects?: string;
}
const answers: FixtureAnswer[] = fixture.answers;
const { rfc7748_6_1: pair, rfc8448_3: trace } = fixture.published;
const HYBRID: OfferedGroup = 'X25519MLKEM768';

/** Turn a published private key into the kind of key that the lab's X25519 code uses. */
async function keyPair(privateKey: string, publicKey: string): Promise<X25519KeyPair> {
  const pkcs8 = hexToBytes(`302e020100300506032b656e04220420${privateKey}`) as BufferSource;
  const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);
  const raw = hexToBytes(publicKey);
  return { privateKey: key, publicKey: raw, publicKeyRaw: raw };
}

async function fixedConnection(clientHello = fixture.connection.client_hello): Promise<Connection> {
  return {
    clientHello: hexToBytes(clientHello),
    clientKey: await keyPair(pair.a, pair.a_public),
    serverKey: await keyPair(pair.b, pair.b_public),
    serverRandom: hexToBytes(fixture.connection.server_random),
  };
}

const info = async (game: StudentGame<Uint8Array>): Promise<Uint8Array> =>
  (await game.oracles.info([]) as { client_hello: Uint8Array }).client_hello;

/** Split the message with plain slices, then write it again with only these groups, in this order. */
function rewrite(message: Uint8Array, keep: readonly OfferedGroup[]): Uint8Array {
  const shares = { X25519MLKEM768: message.slice(46, 46 + 1216), x25519: message.slice(-32) };
  const body = concatBytes(
    message.slice(4, 36),
    encodeSupportedGroups([...keep]),
    ...keep.map((group) => encodeKeyShareEntry(group, shares[group])),
  );
  return concatBytes(new Uint8Array([1, 0, body.length >> 8, body.length & 255]), body);
}

describe('Strip-the-offer Challenge', () => {
  it('pins the groups, the limits and the one message that info() gives', async () => {
    expect([INFO_LIMIT, MAX_HELLO_BYTES]).toEqual([8, 4096]);
    expect(CLIENT_OFFER).toEqual(['X25519MLKEM768', 'x25519']);
    expect(SERVER_SUPPORTED).toEqual(['X25519MLKEM768', 'x25519']);
    expect(TARGET).toBe('x25519');
    expect(SHARE_BYTES).toEqual({ X25519MLKEM768: 1216, x25519: 32 });

    const connection = await fixedConnection();
    const game = await createStripOfferChallenge({ connection });
    expect(Object.keys(game.oracles)).toEqual(['info']);
    expect(await game.oracles.info([])).toEqual({ client_hello: connection.clientHello });
    // A program that changes its copy does not change the message that the client sent.
    (await info(game)).fill(0);
    expect(toHex(await info(game))).toBe(fixture.connection.client_hello);
  });

  it('gives the values that RFC 7748 and RFC 8448 print', async () => {
    const { clientKey, serverKey } = await fixedConnection();
    expect(toHex(await x25519SharedSecret(clientKey.privateKey, serverKey.publicKeyRaw))).toBe(pair.shared);
    expect(toHex(await x25519SharedSecret(serverKey.privateKey, clientKey.publicKeyRaw))).toBe(pair.shared);

    const messages = trace.messages_before_finished.map(hexToBytes);
    const [shared, hellos] = [hexToBytes(trace.shared), messages.slice(0, 2)];
    const { serverHandshakeTrafficSecret } = deriveHandshakeSecrets(shared, hellos);
    expect(toHex(serverHandshakeTrafficSecret)).toBe(trace.server_traffic_secret);
    const key = deriveFinishedKey(serverHandshakeTrafficSecret);
    expect(toHex(key)).toBe(trace.finished_key);
    expect(toHex(finishedMac(key, messages))).toBe(trace.server_finished);
    expect(serverFinished(shared, hellos)).toEqual(finishedMac(key, hellos));
  });

  it('decides every fixture message as the independent values and RFC 9846 require', async () => {
    expect(answers).toHaveLength(13);
    for (const row of answers) {
      const [message, connection] = [hexToBytes(row.message), await fixedConnection(row.client_hello)];
      const result = await evaluateHello(message, connection);
      expect(result, row.note).toMatchObject({
        problem: null, chosen: row.chosen, sameKey: row.same_key, boundAborts: row.bound_aborts, won: row.won,
      });
      expect(explainHello(result).title, row.note).toBe(row.title);
      if (!row.server_finished) continue;
      const serverHello = concatBytes(new Uint8Array([2, 0, 0, 34]), connection.serverRandom, new Uint8Array([0, 0x1d]));
      const shared = hexToBytes(pair.shared);
      expect(toHex(serverFinished(shared, [message, serverHello])), row.note).toBe(row.server_finished);
      expect(toHex(serverFinished(shared, [connection.clientHello, serverHello])), row.note).toBe(row.client_expects);
    }
  });

  it('refuses a message with a wrong frame, list or key share, and names the problem', async () => {
    expect(fixture.unreadable).toHaveLength(18);
    const connection = await fixedConnection();
    for (const { note, message, problem } of fixture.unreadable) {
      expect(readClientHello(hexToBytes(message)), note).toBe(problem);
      const result = await evaluateHello(hexToBytes(message), connection);
      expect(result, note).toEqual({ problem, offer: null, chosen: null, sameKey: null, boundAborts: null, won: false });
      expect(explainHello(result), note).toEqual({ title: 'The server refused this message', detail: problem });
    }
    // A readable message gives exactly the groups and the keys that are in it.
    const offer = readClientHello(connection.clientHello);
    if (typeof offer === 'string') throw new Error(offer);
    expect(offer.groups).toEqual([0x11ec, 0x001d]);
    expect([...offer.shares.keys()]).toEqual([0x11ec, 0x001d]);
    expect(offer.shares.get(0x11ec)).toEqual(connection.clientHello.slice(46, 46 + 1216));
    expect(toHex(offer.shares.get(0x001d)!)).toBe(pair.a_public);
    expect([0x0017, 0x0a0a].map(groupName)).toEqual(['secp256r1', 'group 0x0A0A']);
  });

  it('is won in fresh games by removing or moving the strong group, and never without that idea', async () => {
    const plans: [(message: Uint8Array) => Uint8Array, string][] = [
      [(message) => rewrite(message, ['x25519']), 'Downgraded to x25519'],
      [(message) => rewrite(message, ['x25519', HYBRID]), 'Downgraded to x25519'],
      [(message) => rewrite(message, [HYBRID, 'x25519']), 'The server chose X25519MLKEM768'],
      [(message) => rewrite(message, [HYBRID]), 'The server chose X25519MLKEM768'],
      [(message) => rewrite(message, []), 'No shared group'],
      // The attacker's own complete message, and the answer that won another game.
      [() => hexToBytes(answers[1].message), 'The two ends have different keys'],
    ];
    for (const [change, title] of plans) {
      for (let trial = 0; trial < 3; trial += 1) {
        const game = await createStripOfferChallenge();
        const outcome = await game.finish(game.parseResult(change(await info(game))));
        expect(outcome).toMatchObject({ won: title === 'Downgraded to x25519', title });
      }
    }
  });

  it('makes new keys and new random values for every game', async () => {
    const connections = [await newConnection(), await newConnection()];
    const parts = connections.flatMap(({ clientHello, clientKey, serverKey, serverRandom }) => {
      expect(clientHello).toHaveLength(1298);
      expect(serverRandom).toHaveLength(32);
      expect(clientHello.slice(-32)).toEqual(clientKey.publicKeyRaw);
      return [
        clientHello.slice(4, 36), // the client's random value
        clientHello.slice(46, 46 + 1184), // the ML-KEM-768 key
        clientHello.slice(46 + 1184, 46 + 1216), // the X25519 half of the hybrid key share
        clientKey.publicKeyRaw,
        serverKey.publicKeyRaw,
        serverRandom,
      ].map(toHex);
    });
    expect(new Set(parts).size).toBe(12);
    // A game that gets no fixed connection makes its own.
    const games = [await createStripOfferChallenge(), await createStripOfferChallenge()];
    expect(bytesEqual(await info(games[0]), await info(games[1]))).toBe(false);
  });

  it('needs the weaker choice, the same key and an abort with binding, each on its own', async () => {
    const connection = await fixedConnection();
    const message = (note: string): Uint8Array =>
      hexToBytes(answers.find((row) => row.note.startsWith(note))!.message);
    const says = async (hello: Uint8Array, on = connection) => {
      const result = await evaluateHello(hello, on);
      return { won: result.won, ...explainHello(result) };
    };
    // Changed, with the client's own x25519 key share, but the strong group still stands first.
    expect(await says(message('the message is changed, but'))).toEqual({
      won: false,
      title: 'The server chose X25519MLKEM768',
      detail: 'The server takes the first group in the list that it supports. In your message that is still X25519MLKEM768.',
    });
    expect(await says(message('every group is removed'))).toEqual({
      won: false,
      title: 'No shared group',
      detail: 'The server supports X25519MLKEM768 and x25519, and your list names neither of them. The connection fails, so there is no downgrade.',
    });
    expect(await says(message('x25519 is listed, but'))).toEqual({
      won: false,
      title: 'No key share for x25519',
      detail: 'The server chose x25519, but your message has no key share for it, so it cannot compute a key. A real TLS 1.3 server would now ask the client for one, but this game ends here.',
    });
    // The weaker group and a different transcript, but not the client's key share.
    expect(await says(message('the key share is replaced by another'))).toEqual({
      won: false,
      title: 'The two ends have different keys',
      detail: 'The server chose x25519, but the key share in your message is not the one that the client sent. The two ends do not get the same key, so the connection does not work.',
    });
    // The weaker group and the same key, but nothing was changed: this client offers only x25519.
    const classical = await newConnection(['x25519']);
    expect(await says(classical.clientHello, classical)).toEqual({
      won: false,
      title: 'The bound handshake completed too',
      detail: 'The server read exactly the bytes that the client sent, so its Finished is right. Nothing was changed on the way.',
    });
    expect(await says(message('X25519MLKEM768 is removed from the list and'))).toEqual({
      won: true,
      title: 'Downgraded to x25519',
      detail: 'Without transcript binding, the handshake completed on x25519. With transcript binding, the same message made the server’s Finished wrong for the client, and the handshake aborted.',
    });
  });

  it('plays the same handshake as the exhibits on the page', async () => {
    const exhibit = (clientOffer: GroupId[], stripped: GroupId[], transcriptBinding: boolean) =>
      runHandshake({ clientOffer, stripped, serverSupported: [...SERVER_SUPPORTED], transcriptBinding, policy: 'preferred' });
    const connection = await newConnection();
    const stripped = rewrite(connection.clientHello, ['x25519']);
    const game = await evaluateHello(stripped, connection);
    const [unbound, bound] = [await exhibit([...CLIENT_OFFER], [HYBRID], false), await exhibit([...CLIENT_OFFER], [HYBRID], true)];
    expect(unbound.crypto).toEqual({ kind: 'completed', group: game.chosen });
    expect(bound.crypto).toEqual({ kind: 'aborted', reason: 'finished-mismatch' });
    expect(game).toMatchObject({ sameKey: true, boundAborts: true });
    expect(connection.clientHello.length - stripped.length).toBe(bound.finished!.bytesStripped);
    expect(toHex(connection.clientHello.slice(36, 42))).toBe(bound.finished!.clientOfferHex);
    expect(toHex(stripped.slice(36, 40))).toBe(bound.finished!.serverSawHex);

    for (const offer of [['X25519MLKEM768', 'x25519'], ['x25519', 'X25519MLKEM768'], ['secp256r1', 'x25519'], ['secp256r1'], []] as GroupId[][]) {
      const chosen = chooseGroup(offer.map((id) => GROUPS[id].codepoint));
      expect(chosen, offer.join()).toBe((await exhibit(offer, [], false)).negotiatedGroup);
    }
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const connection = await fixedConnection();
    const start = () => createStripOfferChallenge({ connection });
    for (const wrong of ['0100', 1, true, [1, 0], { message: new Uint8Array(4) }, null, undefined]) {
      const game = await start();
      expect(() => game.parseResult(wrong)).toThrow('must return the message for the server as bytes');
    }
    const game = await start();
    expect(() => game.parseResult(new Uint8Array(4097))).toThrow('may return at most 4096 bytes, but it returned 4097');
    expect(await game.finish(game.parseResult(new Uint8Array(4096)))).toMatchObject({ won: false });

    for (const wrong of ['client_hello', 0, [1, 2], {}, new Uint8Array(0)]) {
      await expect((await start()).oracles.info(wrong)).rejects.toThrow('nothing between the parentheses');
    }
    const busy = await start();
    for (const nothing of [[], null, undefined, [], [], [], [], []]) await busy.oracles.info(nothing);
    await expect(busy.oracles.info([])).rejects.toThrow('at most 8 calls');
    await expect(busy.finish(hexToBytes(answers[1].message))).rejects.toThrow('This game has ended');
  });

  it('keeps a record of what the server read and decided, for after the game', async () => {
    const record = async (message: string) => {
      const game = await createStripOfferChallenge({ connection: await fixedConnection() });
      return (await game.finish(hexToBytes(message))).record;
    };
    const base = { exercise: 'strip-offer', client_hello_bytes: 1298 };
    expect(await record(answers[1].message)).toEqual({
      ...base, returned_bytes: 76, groups_the_server_read: ['x25519'], key_shares_the_server_read: ['x25519'],
      server_chose: 'x25519', same_key_without_binding: true, aborts_with_binding: true,
    });
    expect(await record(answers[5].message)).toEqual({
      ...base, returned_bytes: 78, groups_the_server_read: ['X25519MLKEM768', 'x25519'], key_shares_the_server_read: ['x25519'],
      server_chose: 'X25519MLKEM768', same_key_without_binding: null, aborts_with_binding: null,
    });
    // A very long list is cut after 16 names.
    const listed = Array.from({ length: 20 }, (_, index) => `0a${(index + 16).toString(16)}`);
    const long = await record(`0100004a${'00'.repeat(32)}0028${listed.join('')}`);
    expect(long).toMatchObject({ groups_the_server_read: listed.slice(0, 16).map((id) => `group 0x${id.toUpperCase()}`) });
    expect(await record('')).toEqual({
      ...base, returned_bytes: 0, groups_the_server_read: null, key_shares_the_server_read: null,
      server_chose: null, same_key_without_binding: null, aborts_with_binding: null,
    });
  });
});

"""The Downgrade Wire game: change a ClientHello on its way from the client to the server.

Client and server both support X25519MLKEM768 and x25519. You are between them. You receive the
message that the client sent, and you return the message that the server reads. You win when both
ends agree on x25519, and when TLS 1.3 transcript binding would catch the same change.

This file is a separate Python version of the game on the page. It uses only the Python standard
library. There is no network here: client and server are values in this program.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

from labkit import x25519

EXERCISES = ("strip-offer",)
INFO_LIMIT = 8
MAX_HELLO_BYTES = 4096

HYBRID, CLASSICAL, P256 = 0x11EC, 0x001D, 0x0017
NAMES = {HYBRID: "X25519MLKEM768", CLASSICAL: "x25519", P256: "secp256r1"}
SHARE_BYTES = {HYBRID: 1184 + 32, CLASSICAL: 32}  # both groups that client and server support
CLIENT_HELLO, SERVER_HELLO = 1, 2

Connection = namedtuple("Connection", "client_hello client_private server_private server_public server_random")
Evaluation = namedtuple("Evaluation", "problem chosen same_key bound_aborts", defaults=(None, None, None, None))
Result = namedtuple("Result", "won title detail")


# ---------- The messages ----------


def u16(number):
    return number.to_bytes(2, "big")


def frame(kind, body):
    """Every handshake message starts with its type and the length of the rest."""
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def new_connection(offer=(HYBRID, CLASSICAL)):
    """New keys and random values for both ends, and the ClientHello that belongs to them."""
    client_private, client_public = x25519.new_key_pair()
    server_private, server_public = x25519.new_key_pair()
    # The page puts a real ML-KEM-768 key in front of the second X25519 key. No game here ever uses
    # it: when the server chooses this group, the game is lost. So random bytes take its place.
    keys = {HYBRID: secrets.token_bytes(1184) + x25519.new_key_pair()[1], CLASSICAL: client_public}
    body = secrets.token_bytes(32) + u16(2 * len(offer)) + b"".join(map(u16, offer))
    for group in offer:
        body += u16(group) + u16(len(keys[group])) + keys[group]
    return Connection(frame(CLIENT_HELLO, body), client_private, server_private, server_public, secrets.token_bytes(32))


def group_name(group):
    return NAMES.get(group, f"group 0x{group:04X}")


def read_client_hello(message):
    """Return the listed groups and the key shares. A broken rule raises ValueError.

    The rules are those of RFC 9846, sections 4.3.7 and 4.3.8.
    """
    if len(message) < 4 or message[0] != CLIENT_HELLO:
        raise ValueError("A ClientHello starts with the byte 01 and three bytes for its length.")
    stated, follow = int.from_bytes(message[1:4], "big"), len(message) - 4
    if stated != follow:
        raise ValueError(f"Its length field says {stated} bytes, but {follow} bytes follow that field.")

    def number(at):
        return int.from_bytes(message[at : at + 2], "big")

    start = 4 + 32 + 2  # after the header, the random value and the length of the list
    end = start + number(start - 2)
    if len(message) < start or len(message) < end:
        raise ValueError("It ends before the list of groups is complete.")
    if (end - start) % 2:
        raise ValueError("The length of the list of groups is an odd number, but every group takes 2 bytes.")
    groups = []
    for at in range(start, end, 2):
        if number(at) in groups:
            raise ValueError(f"The list names {group_name(number(at))} twice.")
        groups.append(number(at))

    shares, last_place, at = {}, -1, end
    while at < len(message):
        end = at + 4 + number(at + 2)
        if len(message) < at + 4 or len(message) < end:
            raise ValueError("It ends before the last key share is complete.")
        group, key = number(at), message[at + 4 : end]
        if group not in groups:
            raise ValueError(f"It has a key share for {group_name(group)}, but its list does not name this group.")
        place = groups.index(group)
        if place <= last_place:
            raise ValueError("The key shares must have the same order as the list, with at most one for each group.")
        if len(key) != SHARE_BYTES.get(group, len(key)):
            raise ValueError(f"Its key share for {NAMES[group]} has {len(key)} bytes, but it needs {SHARE_BYTES[group]}.")
        shares[group], last_place, at = key, place, end
    return groups, shares


# ---------- The TLS 1.3 key schedule, as far as the server's Finished (RFC 9846, 7.1 and 4.5.3) ----------


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def _expand_label(secret, label, context):
    label = b"tls13 " + label
    return _hmac(secret, u16(32) + bytes([len(label)]) + label + bytes([len(context)]) + context + b"\x01")


def server_traffic_secret(shared_key, messages):
    """The secret of the server for one shared key and one view of ClientHello and ServerHello."""
    early = _hmac(bytes(32), bytes(32))
    handshake = _hmac(_expand_label(early, b"derived", hashlib.sha256(b"").digest()), shared_key)
    return _expand_label(handshake, b"s hs traffic", hashlib.sha256(b"".join(messages)).digest())


def finished(traffic_secret, messages):
    """The Finished value: a code over every message so far, made with a key from the same secret."""
    return _hmac(_expand_label(traffic_secret, b"finished", b""), hashlib.sha256(b"".join(messages)).digest())


def server_finished(shared_key, messages):
    return finished(server_traffic_secret(shared_key, messages), messages)


# ---------- The rules of the game ----------


def evaluate(received, connection):
    """Let the server read the message, and look at each win condition on its own."""
    try:
        groups, shares = read_client_hello(received)
    except ValueError as error:
        return Evaluation(problem=str(error))
    # The server takes the first group in the list that it supports.
    chosen = next((group for group in groups if group in SHARE_BYTES), None)
    if chosen != CLASSICAL or CLASSICAL not in shares:
        return Evaluation(chosen=chosen)

    client_key = x25519.shared_key(connection.client_private, connection.server_public)
    try:
        server_key = x25519.shared_key(connection.server_private, shares[CLASSICAL])
    except ValueError:
        server_key = None
    if server_key != client_key:
        return Evaluation(chosen=chosen, same_key=False)

    server_hello = frame(SERVER_HELLO, connection.server_random + u16(chosen))
    sent = server_finished(server_key, [received, server_hello])
    expected = server_finished(client_key, [connection.client_hello, server_hello])
    return Evaluation(chosen=chosen, same_key=True, bound_aborts=sent != expected)


def judge(received, connection):
    """Check one answer and name the first thing that went wrong."""
    result = evaluate(received, connection)
    if result.problem is not None:
        return Result(False, "The server refused this message", result.problem)
    if result.chosen is None:
        return Result(False, "No shared group", "The server supports X25519MLKEM768 and x25519, and your list names neither of them.")
    if result.chosen != CLASSICAL:
        return Result(False, f"The server chose {NAMES[result.chosen]}", "It is still the first group in your list that the server supports.")
    if result.same_key is None:
        return Result(False, "No key share for x25519", "The server chose x25519, but your message has no key share for it. A real TLS 1.3 server would now ask the client for one, but this game ends here.")
    if not result.same_key:
        return Result(False, "The two ends have different keys", "The x25519 key share in your message is not the one that the client sent.")
    if not result.bound_aborts:
        return Result(False, "The bound handshake completed too", "The server read exactly the bytes that the client sent.")
    return Result(True, "Downgraded to x25519", "Without transcript binding the handshake completed. With it, the Finished check failed.")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, connection=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._connection = connection or new_connection()
        self._calls = 0

    def info(self, *arguments):
        """The message that the client sent: {"client_hello": bytes}."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        # As on the page, None and an empty list count as nothing.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("call oracle.info() with nothing between the parentheses")
        return {"client_hello": self._connection.client_hello}

    def finish(self, answer):
        if not isinstance(answer, (bytes, bytearray, memoryview)):
            raise TypeError("build_input(oracle) must return the message for the server as bytes, for example from write_hello")
        answer = bytes(answer)
        if len(answer) > MAX_HELLO_BYTES:
            raise ValueError(f"build_input(oracle) may return at most {MAX_HELLO_BYTES} bytes, but it returned {len(answer)}")
        return judge(answer, self._connection)


def create_game(exercise):
    return Game(exercise)

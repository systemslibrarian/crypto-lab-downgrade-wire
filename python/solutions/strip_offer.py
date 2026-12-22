STRONG = 0x11EC  # the number of X25519MLKEM768 in the message


def read_hello(message: bytes):
    """Split a ClientHello into its random value, its list of groups and its key shares."""

    def number(at: int) -> int:
        return int.from_bytes(message[at : at + 2], "big")

    random = message[4:36]
    at = 38 + number(36)
    groups = [number(i) for i in range(38, at, 2)]
    shares = []
    while at < len(message):
        end = at + 4 + number(at + 2)
        shares.append((number(at), message[at + 4 : end]))
        at = end
    return random, groups, shares


def write_hello(random: bytes, groups: list, shares: list) -> bytes:
    """Put a ClientHello together again. This also writes every length field."""
    body = random + (2 * len(groups)).to_bytes(2, "big")
    for group in groups:
        body += group.to_bytes(2, "big")
    for group, key in shares:
        body += group.to_bytes(2, "big") + len(key).to_bytes(2, "big") + key
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_input(oracle) -> bytes:
    hello = oracle.info()["client_hello"]
    random, groups, shares = read_hello(hello)

    # The server takes the first group in the list that it supports. X25519MLKEM768 stands first.
    # Remove it, and x25519 is the first one.
    groups = [group for group in groups if group != STRONG]

    # A key share needs a group in the list, so the key share of X25519MLKEM768 must go as well.
    # The key share of x25519 stays as it is. Both ends then compute the same key.
    shares = [(group, key) for group, key in shares if group != STRONG]

    # The message is now 1222 bytes shorter. Without transcript binding nobody notices.
    # With transcript binding, the client and the server hash different bytes, and Finished fails.
    return write_hello(random, groups, shares)

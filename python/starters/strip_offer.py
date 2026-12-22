NAMES = {0x11EC: "X25519MLKEM768", 0x001D: "x25519"}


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

    # groups is a list of numbers, with the client's favourite first.
    # shares is a list of pairs: (group, key).
    print("list of groups:", [NAMES[group] for group in groups])
    for group, key in shares:
        print("key share for", NAMES[group], "with", len(key), "bytes")

    # TODO: change groups and shares, so that the server chooses x25519.
    # For now the server gets the message exactly as the client sent it.

    return write_hello(random, groups, shares)

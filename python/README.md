# Downgrade Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-downgrade-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install, and nothing here
uses a network. The client and the server are values inside one small program.

## Start here

1. Open `starters/strip_offer.py` and read it. It already splits the message into fields and puts it
   together again.
2. Run it. The server still chooses X25519MLKEM768, so the program wins no games yet.

   ```sh
   python3 run_game.py starters/strip_offer.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

| File | Your program receives | It must return |
| --- | --- | --- |
| `strip_offer.py` | `oracle.info()["client_hello"]`, the message that the client sent, as bytes | the message that the server will read, as bytes |

The message is a ClientHello, the first message of a TLS connection. It lists the groups that the client
supports. A group is one way to agree on a key. For each group the message also carries a public key,
called a key share.

The client and the server both support X25519MLKEM768, the strong group, and x25519, the weaker group.
You stand between them. You win when all three things are true:

1. The server accepts your message and chooses x25519. It takes the first group in the list that it
   supports.
2. The client and the server compute the same key. Without transcript binding, the handshake then
   completes on x25519.
3. With TLS 1.3 transcript binding, the same message makes the handshake abort. The server sends
   Finished, a check value over every byte of the messages so far. The client computes this value
   itself, and the two differ.

You may call `oracle.info()` up to 8 times per game, and you return one message of at most 4,096 bytes.
Every game has new keys and new random values.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## The message

| Bytes | Meaning |
| --- | --- |
| `01`, then 3 bytes | the type ClientHello, and the length of everything after it |
| 32 bytes | the client's random value |
| 2 bytes, then 2 bytes for each group | the length of the list, and the groups. The client's favourite stands first |
| for each key share: 2 + 2 bytes, then the key | the group, the length of the key, and the key |

X25519MLKEM768 has the number `0x11EC`, and x25519 has the number `0x001D`. This is the short form of the
message that the page uses. A real ClientHello has more fields. The server refuses a message with wrong
lengths, with a group that is listed twice, or with a key share for a group that is not in the list.
The key shares must have the same order as the list. When the server chooses x25519 and finds no key share
for it, the game is lost. A real TLS 1.3 server would ask the client for one.

## A hint

Open the page and find the panel "Break it yourself: strip the offer". Press "Play the downgrade". Then
choose "TLS 1.3 (transcript-bound)", press "Run handshake" and open "Show the Finished MAC". It names the
two parts of the ClientHello that the attacker deleted. That panel calls the list of groups
`supported_groups`.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the client, the server, the Finished check and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: small helper functions, X25519 in plain Python, and the code that runs your program in its
  own process. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The page makes a real ML-KEM-768 key for X25519MLKEM768. This kit puts random bytes of the same length
there. That changes nothing in the game, because a game in which the server chooses that group is
already lost.

The cryptography here is small teaching code. Real software should use a maintained and reviewed TLS
library.

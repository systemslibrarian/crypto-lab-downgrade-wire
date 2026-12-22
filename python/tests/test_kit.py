"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import x25519  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "strip-offer.json").read_text(encoding="utf-8"))
EXERCISE = "strip-offer"
PAIR = FIXTURE["published"]["rfc7748_6_1"]
WINNER = bytes.fromhex(FIXTURE["answers"][1]["message"])


def fixed_connection(client_hello=None):
    fixed = FIXTURE["connection"]
    return oracle.Connection(
        client_hello=bytes.fromhex(client_hello or fixed["client_hello"]),
        client_private=bytes.fromhex(fixed["client_private"]),
        server_private=bytes.fromhex(fixed["server_private"]),
        server_public=bytes.fromhex(PAIR["b_public"]),
        server_random=bytes.fromhex(fixed["server_random"]),
    )


def finish(message, client_hello=None):
    return oracle.Game(EXERCISE, fixed_connection(client_hello)).finish(message)


class CryptoTests(unittest.TestCase):
    def test_x25519_gives_the_values_of_rfc_7748(self):
        a, b = bytes.fromhex(PAIR["a"]), bytes.fromhex(PAIR["b"])
        self.assertEqual(x25519.shared_key(a, x25519.BASE).hex(), PAIR["a_public"])
        self.assertEqual(x25519.shared_key(b, x25519.BASE).hex(), PAIR["b_public"])
        self.assertEqual(x25519.shared_key(a, bytes.fromhex(PAIR["b_public"])).hex(), PAIR["shared"])
        self.assertEqual(x25519.shared_key(b, bytes.fromhex(PAIR["a_public"])).hex(), PAIR["shared"])
        for no_key in (0, 1, x25519.P):
            with self.assertRaises(ValueError):
                x25519.shared_key(a, no_key.to_bytes(32, "little"))

    def test_the_key_schedule_gives_the_values_of_rfc_8448(self):
        published = FIXTURE["published"]["rfc8448_3"]
        messages = [bytes.fromhex(message) for message in published["messages_before_finished"]]
        secret = oracle.server_traffic_secret(bytes.fromhex(published["shared"]), messages[:2])
        self.assertEqual(secret.hex(), published["server_traffic_secret"])
        self.assertEqual(oracle.finished(secret, messages).hex(), published["server_finished"])


class GameTests(unittest.TestCase):
    def test_every_fixture_message_gets_the_independent_decision(self):
        self.assertEqual(len(FIXTURE["answers"]), 13)
        for row in FIXTURE["answers"]:
            message, connection = bytes.fromhex(row["message"]), fixed_connection(row.get("client_hello"))
            result = oracle.evaluate(message, connection)
            chosen = None if result.chosen is None else oracle.NAMES[result.chosen]
            self.assertEqual(
                (result.problem, chosen, result.same_key, result.bound_aborts),
                (None, row["chosen"], row["same_key"], row["bound_aborts"]), row["note"],
            )
            verdict = finish(message, row.get("client_hello"))
            self.assertEqual((verdict.won, verdict.title), (row["won"], row["title"]), row["note"])
            if "server_finished" in row:
                server_hello = bytes([2, 0, 0, 34]) + connection.server_random + bytes([0, 0x1D])
                for view, value in ((message, "server_finished"), (connection.client_hello, "client_expects")):
                    found = oracle.server_finished(bytes.fromhex(PAIR["shared"]), [view, server_hello])
                    self.assertEqual(found.hex(), row[value], row["note"])

    def test_a_message_that_breaks_a_rule_is_refused_with_its_first_problem(self):
        self.assertEqual(len(FIXTURE["unreadable"]), 18)
        for row in FIXTURE["unreadable"]:
            result = finish(bytes.fromhex(row["message"]))
            self.assertEqual(result, (False, "The server refused this message", row["problem"]), row["note"])

    def test_every_game_makes_new_keys_and_random_values(self):
        parts = set()
        for _ in range(5):
            connection = oracle.new_connection()
            hello = connection.client_hello
            self.assertEqual(len(hello), 1298)
            groups, shares = oracle.read_client_hello(hello)
            self.assertEqual((groups, list(shares)), ([0x11EC, 0x001D], [0x11EC, 0x001D]))
            hybrid = shares[0x11EC]
            parts |= {hello[4:36], hybrid[:1184], hybrid[1184:], shares[0x001D], *connection[1:]}
        self.assertEqual(len(parts), 5 * 8)

    def test_info_gives_the_message_of_the_client_and_nothing_else(self):
        game = oracle.Game(EXERCISE, fixed_connection())
        expected = {"client_hello": bytes.fromhex(FIXTURE["connection"]["client_hello"])}
        for nothing in ((), (None,), ([],), ((),)):
            self.assertEqual(game.info(*nothing), expected)

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "0100", 1, [1, 0], (1, 0), True, {"message": WINNER}):
            with self.assertRaisesRegex(TypeError, "must return the message for the server as bytes"):
                finish(wrong)
        with self.assertRaisesRegex(ValueError, "at most 4096 bytes, but it returned 4097"):
            finish(bytes(4097))
        self.assertFalse(finish(bytes(4096)).won)
        for wrong in ((5,), (0,), ("",), (b"",), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.Game(EXERCISE, fixed_connection()).info(*wrong)
        game = oracle.Game(EXERCISE, fixed_connection())
        for _ in range(8):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaises(ValueError):
            oracle.create_game("other")


class ProgramTests(unittest.TestCase):
    def test_a_program_gets_only_info_and_a_caught_error_still_ends_the_game(self):
        def build_input(oracle):
            self.assertEqual([name for name in dir(oracle) if not name.startswith("_")], ["info"])
            try:
                oracle.info(5)
            except TypeError:
                pass
            return WINNER

        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            run_game.play(build_input, EXERCISE)

    def test_every_kind_of_bytes_is_read_alike(self):
        for value in (WINNER, bytearray(WINNER), memoryview(WINNER), memoryview(WINNER).cast("H")):
            self.assertTrue(finish(value).won)

    def test_the_solution_wins_and_the_control_removes_the_wrong_group(self):
        path = ROOT / "solutions" / "strip_offer.py"
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count("STRONG = 0x11EC"), 1)
        with tempfile.TemporaryDirectory() as folder:
            control = Path(folder) / "control.py"
            control.write_text(text.replace("STRONG = 0x11EC", "STRONG = 0x001D"), encoding="utf-8")
            for program, title in ((path, "Downgraded to x25519"), (control, "The server chose X25519MLKEM768")):
                start = run_game.load_program(program)
                for _ in range(10):
                    self.assertEqual(run_game.play(start(), EXERCISE).title, title)

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "strip-offer: 2/2 wins"), ("starters", "strip-offer: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "strip_offer.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()

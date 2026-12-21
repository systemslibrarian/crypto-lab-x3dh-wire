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
from labkit import aes_gcm, curve25519  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "replace-bundle.json").read_text(encoding="utf-8"))
PUBLISHED = FIXTURE["published"]
SOLUTION = (ROOT / "solutions" / "replace_bundle.py").read_text(encoding="utf-8")
MESSAGE = FIXTURE["message"].encode()


def from_hex(values):
    return {name: bytes.fromhex(value) for name, value in values.items()}


def fixture_state():
    private, public = from_hex(FIXTURE["alice"]["private"]), from_hex(FIXTURE["alice"]["public"])
    alice = {name: {"private": private[name], "public": public[name]} for name in private}
    return oracle.State(from_hex(FIXTURE["bob"]["bundle"]), alice, FIXTURE["message"])


def own_bundle(**changes):
    return {**from_hex(FIXTURE["student"]["bundle"]), **changes}


def fixture_game():
    return oracle.Game("replace-bundle", fixture_state())


class PrimitiveTests(unittest.TestCase):
    def test_x25519_gives_the_values_in_rfc_7748(self):
        first, pair = from_hex(PUBLISHED["rfc7748_5_2"]), from_hex(PUBLISHED["rfc7748_6_1"])
        self.assertEqual(curve25519.x25519(first["scalar"], first["u"]), first["out"])
        self.assertEqual(curve25519.x25519(pair["a"], (9).to_bytes(32, "little")), pair["a_public"])
        self.assertEqual(curve25519.x25519(pair["a"], pair["b_public"]), pair["shared"])
        self.assertEqual(curve25519.x25519(pair["b"], pair["a_public"]), pair["shared"])
        with self.assertRaises(ValueError):
            curve25519.x25519(pair["a"], bytes(32))

    def test_signatures_in_rfc_8032_are_valid_and_changed_ones_are_not(self):
        for row in PUBLISHED["rfc8032_7_1"]:
            key, message, signature = (bytes.fromhex(row[name]) for name in ("x25519_public", "message", "signature"))
            self.assertTrue(curve25519.verify(key, message, signature), row["test"])
            self.assertFalse(curve25519.verify(key, message + b"\x00", signature), row["test"])
            self.assertFalse(curve25519.verify(key, message, signature[:63] + bytes([signature[63] ^ 1])), row["test"])
        for _ in range(8):  # both cases of the even-x rule turn up, each with probability one half
            own, other = curve25519.new_key_pair(), curve25519.new_key_pair()
            signature = curve25519.sign(own["private"], b"hello")
            self.assertTrue(curve25519.verify(own["public"], b"hello", signature))
            self.assertFalse(curve25519.verify(other["public"], b"hello", signature))

    def test_hkdf_and_aes_gcm_give_the_published_values(self):
        hkdf, gcm = from_hex(PUBLISHED["rfc5869_a1"]), from_hex(PUBLISHED["nist_aes256_gcm"])
        self.assertEqual(oracle.hkdf_sha256(hkdf["ikm"], hkdf["salt"], hkdf["info"], 42), hkdf["okm"])
        data = gcm["ciphertext_and_tag"]
        self.assertEqual(aes_gcm.encrypt(gcm["key"], gcm["iv"], gcm["plaintext"]), data)
        self.assertEqual(aes_gcm.decrypt(gcm["key"], gcm["iv"], data), gcm["plaintext"])
        for changed in (data[:-1] + bytes([data[-1] ^ 1]), bytes([data[0] ^ 1]) + data[1:]):
            self.assertIsNone(aes_gcm.decrypt(gcm["key"], gcm["iv"], changed))


class ProtocolTests(unittest.TestCase):
    def test_both_sessions_give_the_values_of_the_cryptography_package(self):
        alice = from_hex(FIXTURE["alice"]["public"])
        for side, name in (("bob", "session_with_bob_bundle"), ("student", "session_with_student_bundle")):
            private, session = from_hex(FIXTURE[side]["private"]), from_hex(FIXTURE[name])
            game = fixture_game()
            values = [
                game.dh(private["SPK_B"], alice["IK_A"]),
                game.dh(private["IK_B"], alice["EK_A"]),
                game.dh(private["SPK_B"], alice["EK_A"]),
                game.dh(private["OPK_B"], alice["EK_A"]),
            ]
            self.assertEqual(values, [session[f"dh{number}"] for number in (1, 2, 3, 4)], side)
            self.assertEqual(game.derive_sk(*values), session["sk"], side)
            self.assertEqual(game.derive_sk(values), session["sk"], side)
            self.assertEqual(game.decrypt(session["sk"], session["iv"], session["ciphertext"]), MESSAGE, side)
            self.assertEqual(aes_gcm.encrypt(session["sk"], session["iv"], MESSAGE), session["ciphertext"], side)

    def test_alice_decides_as_the_fixture_says(self):
        bob = from_hex(FIXTURE["bob"]["bundle"])
        decisions = FIXTURE["signature_decisions"]
        rows = (
            (bob, decisions["bob_bundle_under_IK_B_of_bob"]),
            (own_bundle(), decisions["own_bundle_under_own_IK_B"]),
            (own_bundle(IK_B=bob["IK_B"]), decisions["own_SPK_B_and_signature_under_IK_B_of_bob"]),
        )
        for bundle, accepted in rows:
            self.assertEqual(fixture_game().send_bundle(bundle)["accepted"], accepted)
        reply = fixture_game().send_bundle(own_bundle())
        sk = bytes.fromhex(FIXTURE["session_with_student_bundle"]["sk"])
        self.assertEqual(fixture_game().decrypt(sk, reply["iv"], reply["ciphertext"]), MESSAGE)
        self.assertEqual({name: reply[name].hex() for name in ("IK_A", "EK_A")}, FIXTURE["alice"]["public"])


class GameTests(unittest.TestCase):
    def title(self, bundle, answer=MESSAGE):
        game = fixture_game()
        if bundle is not None:
            game.send_bundle(bundle)
        result = game.finish(answer)
        self.assertEqual(result.won, result.title == "You read the message Alice wrote")
        return result.title

    def test_each_part_of_the_win_rule_matters_on_its_own(self):
        bob = fixture_state().bob_bundle
        self.assertEqual(self.title(own_bundle()), "You read the message Alice wrote")
        self.assertEqual(self.title(None), "Alice got no bundle")
        self.assertEqual(self.title(own_bundle(signature=bob["signature"])), "Alice refused the bundle")
        self.assertEqual(self.title(own_bundle(IK_B=bob["IK_B"])), "Alice refused the bundle")
        self.assertEqual(self.title(own_bundle(OPK_B=bytes(32))), "Alice refused the bundle")
        for answer in (b"", MESSAGE[1:], MESSAGE + b" ", MESSAGE[:40] + bytes([MESSAGE[40] ^ 1]) + MESSAGE[41:]):
            self.assertEqual(self.title(own_bundle(), answer), "This is not the message Alice wrote")
        self.assertEqual(self.title(bob), "The identity check accepts this bundle")

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        first, second = oracle.new_state(), oracle.new_state()
        for state in (first, second):
            self.assertRegex(state.message, r"^Hi Bob, the code for the door is [0-9a-f]{16}\.$")
        self.assertNotEqual(first.message, second.message)
        for name in oracle.BUNDLE_ENTRIES:
            self.assertNotEqual(first.bob_bundle[name], second.bob_bundle[name])
        for name in ("IK_A", "EK_A"):
            self.assertNotEqual(first.alice[name], second.alice[name])
        self.assertNotEqual(oracle.create_game("replace-bundle").info(), oracle.create_game("replace-bundle").info())
        self.assertEqual(fixture_game().info(), from_hex(FIXTURE["bob"]["bundle"]))

    def test_wrong_values_stop_the_game_with_a_plain_error(self):
        key, pair = bytes([7]) * 32, curve25519.new_key_pair()
        rows = (
            (lambda game: game.sign(pair, key), "Take one key out of the pair"),
            (lambda game: game.dh(key, key[1:]), "public_key must be 32 bytes, but it is 31 bytes"),
            (lambda game: game.dh(key[:1], key), "private_key must be 32 bytes, but it is 1 byte\\."),
            (lambda game: game.dh(key, bytes(32)), "all zeros"),
            (lambda game: game.derive_sk(key, key, key), "exactly these 4 values"),
            (lambda game: game.derive_sk(key, key, key, "key"), "dh4 must be 32 bytes, but it is text"),
            (lambda game: game.decrypt(key, key, key), "iv must be 12 bytes"),
            (lambda game: game.decrypt(key, bytes(12), bytes(15)), "at least 16 bytes, but it is 15 bytes"),
            (lambda game: game.send_bundle(key), "needs one dictionary"),
            (lambda game: game.send_bundle(), "needs one dictionary"),
            (lambda game: game.send_bundle(own_bundle(), own_bundle()), "needs one dictionary"),
            (lambda game: game.send_bundle({"IK_B": key}), "no entry SPK_B, OPK_B, signature"),
            (lambda game: game.send_bundle(own_bundle(SPK_id=1)), "may not have the entry SPK_id"),
            (lambda game: game.send_bundle(own_bundle(IK_B=pair)), 'bundle\\["IK_B"\\] must be 32 bytes, but it is a dictionary'),
            (lambda game: game.send_bundle(own_bundle(signature=key)), "must be 64 bytes, but it is 32 bytes"),
            (lambda game: game.finish(FIXTURE["message"]), "as bytes, but it returned text"),
            (lambda game: game.finish(None), "as bytes, but it returned None"),
            (lambda game: game.finish(bytes(16_385)), "your answer may have at most 16384 bytes"),
            (lambda game: game.decrypt(key, bytes(12), bytes(16_385)), "ciphertext may have at most 16384 bytes"),
            (lambda game: game.info("IK_B"), "oracle.info\\(\\) with nothing between"),
            (lambda game: game.dh(key), "oracle.dh\\(private_key, public_key\\) with exactly these 2 values"),
        )
        for action, says in rows:
            with self.assertRaisesRegex((TypeError, ValueError), says):
                action(fixture_game())
        with self.assertRaises(ValueError):
            oracle.Game("another-game")

    def test_one_list_of_values_and_every_kind_of_bytes_work_as_on_the_page(self):
        key, session = curve25519.new_key_pair(), from_hex(FIXTURE["session_with_student_bundle"])
        game = fixture_game()
        expected = game.dh(key["private"], key["public"])
        self.assertEqual(game.dh([key["private"], key["public"]]), expected)
        self.assertEqual(game.dh(bytearray(key["private"]), memoryview(key["public"])), expected)
        self.assertEqual(game.decrypt((session["sk"], session["iv"], memoryview(session["ciphertext"]))), MESSAGE)
        game.send_bundle(own_bundle())
        self.assertTrue(game.finish(memoryview(MESSAGE)).won)
        self.assertFalse(game.finish(bytes(16_384)).won)

    def test_an_opened_message_is_read_as_text_as_on_the_page(self):
        key, iv = bytes(range(32)), bytes(12)
        for written, given in ((b"", b""), ("a\u00e9\u20ac".encode(), "a\u00e9\u20ac".encode()), (b"a\xff", "a\ufffd".encode()), (b"\xef\xbb\xbfa", b"a")):
            self.assertEqual(fixture_game().decrypt(key, iv, aes_gcm.encrypt(key, iv, written)), given)

    def test_a_wrong_key_gives_no_bytes_and_the_limits_hold(self):
        game, session = fixture_game(), from_hex(FIXTURE["session_with_student_bundle"])
        self.assertEqual(game.decrypt(bytes(32), session["iv"], session["ciphertext"]), b"")
        game.send_bundle(own_bundle())
        with self.assertRaisesRegex(RuntimeError, "allows 1 call"):
            game.send_bundle(own_bundle())
        busy = fixture_game()
        for _ in range(oracle.FREE_LIMIT):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 60 free calls"):
            busy.new_key_pair()


class ProgramTests(unittest.TestCase):
    def play(self, path, exercise="replace-bundle"):
        return run_game.play(run_game.load_program(path)(), exercise)

    def test_a_program_gets_the_methods_of_the_game_and_nothing_else(self):
        view, _ = run_game.open_oracle(fixture_game())
        methods = [name for name in dir(view) if not name.startswith("_")]
        self.assertEqual(methods, ["decrypt", "derive_sk", "dh", "info", "new_key_pair", "send_bundle", "sign"])
        for name in ("finish", "_state", "_reply"):
            with self.assertRaisesRegex(AttributeError, "The oracle has no method"):
                getattr(view, name)

    def test_the_first_broken_rule_ends_the_game_even_when_the_program_catches_it(self):
        def stubborn(solution, broken):
            def recover(oracle):
                try:
                    broken(oracle)
                except Exception:
                    pass
                return solution(oracle)
            return recover

        solution = run_game.load_program(ROOT / "solutions" / "replace_bundle.py")()
        self.assertTrue(run_game.play(stubborn(solution, lambda oracle: None), "replace-bundle").won)
        for broken, says in (
            (lambda oracle: oracle.dh(b"", b""), "private_key must be 32 bytes"),
            (lambda oracle: oracle.info("IK_B"), "nothing between"),
            (lambda oracle: oracle.send_bundle({}), "no entry IK_B"),
            (lambda oracle: [oracle.info() for _ in range(61)], "at most 60 free calls"),
        ):
            with self.assertRaisesRegex(Exception, says):
                run_game.play(stubborn(solution, broken), "replace-bundle")

    def test_the_solution_wins_and_the_control_is_refused(self):
        control = SOLUTION.replace('identity["public"],', 'oracle.info()["IK_B"],', 1)
        self.assertIn('"IK_B": oracle.info()["IK_B"],', control)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "control.py"
            path.write_text(control, encoding="utf-8")
            for _ in range(5):
                self.assertTrue(self.play(ROOT / "solutions" / "replace_bundle.py").won)
                self.assertEqual(self.play(path).title, "Alice refused the bundle")

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "replace-bundle: 2/2 wins"), ("starters", "replace-bundle: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "replace_bundle.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()

# X3DH Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/replace_bundle.py` and read it. It gives Alice the bundle that Bob made.
2. Run it. You cannot read what Alice writes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/replace_bundle.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

You are the server. Bob left his prekey bundle with you and went offline. A prekey bundle is a set of
public keys that lets Alice write to Bob while he is away. Alice asks you for the bundle, checks the
signature in it, and sends her first message. She does not compare Bob's identity key `IK_B` with a
copy she trusts. Your program must return her message. It is 50 bytes of plain text.

| Method | What it gives you |
| --- | --- |
| `oracle.info()` | the bundle from Bob: a dictionary with `IK_B`, `SPK_B`, `OPK_B` and `signature` |
| `oracle.new_key_pair()` | a new key pair of your own: a dictionary with `private` and `public` |
| `oracle.sign(private_key, public_key)` | a signature on a public key, made with a private key that you have |
| `oracle.send_bundle(bundle)` | the answer from Alice, see below |
| `oracle.dh(private_key, public_key)` | the DH value of a private key and a public key |
| `oracle.derive_sk(dh1, dh2, dh3, dh4)` | the key `SK` that belongs to four DH values |
| `oracle.decrypt(sk, iv, ciphertext)` | the message, or `b""` when the key does not open it |

Keys, DH values and `SK` have 32 bytes. A signature has 64 bytes.

If Alice accepts your bundle, her answer has `"accepted": True` and the entries `IK_A`, `EK_A`, `iv`
and `ciphertext`. `IK_A` and `EK_A` are her public keys. If she refuses it, her answer has
`"accepted": False` and a `reason`.

Alice computes four Diffie-Hellman (DH) values like this:

| Value | Her private key | Public key from the bundle |
| --- | --- | --- |
| DH1 | `IK_A` | `SPK_B` |
| DH2 | `EK_A` | `IK_B` |
| DH3 | `EK_A` | `SPK_B` |
| DH4 | `EK_A` | `OPK_B` |

## How to win

Every game makes new keys for Alice and Bob and a new message. You win when Alice accepts your bundle,
your program returns exactly the message she wrote, and an Alice who compares `IK_B` with a copy she
trusts would refuse the same bundle.

You can call `oracle.send_bundle` once per game. All other methods are free, up to 60 calls per game.
You return one answer, as bytes.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: Alice, Bob's bundle and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve, AES-GCM and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The cryptographic code here is slow and made for this game only. Real messengers should use a
maintained and reviewed library.

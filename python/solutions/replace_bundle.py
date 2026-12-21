def recover(oracle) -> bytes:
    # Make one key pair of my own for each of Bob's three public keys.
    identity = oracle.new_key_pair()
    prekey = oracle.new_key_pair()
    one_time = oracle.new_key_pair()

    # Replace the whole bundle. Alice checks the signature with the IK_B that is in
    # the bundle. That key is mine now, so my own signature is valid for her.
    bundle = {
        "IK_B": identity["public"],
        "SPK_B": prekey["public"],
        "OPK_B": one_time["public"],
        "signature": oracle.sign(identity["private"], prekey["public"]),
    }
    reply = oracle.send_bundle(bundle)
    if not reply["accepted"]:
        return b""

    # Do what Bob would do, but with my private keys. A DH value is the same from both
    # sides, so these are the four values that Alice computed.
    dh1 = oracle.dh(prekey["private"], reply["IK_A"])
    dh2 = oracle.dh(identity["private"], reply["EK_A"])
    dh3 = oracle.dh(prekey["private"], reply["EK_A"])
    dh4 = oracle.dh(one_time["private"], reply["EK_A"])

    # The same values give the same key SK, and that key opens the message.
    sk = oracle.derive_sk(dh1, dh2, dh3, dh4)
    return oracle.decrypt(sk, reply["iv"], reply["ciphertext"])

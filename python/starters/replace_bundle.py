def recover(oracle) -> bytes:
    # You are the server. This is the bundle that Bob left with you.
    bob = oracle.info()
    for name, value in bob.items():
        print(name, value.hex())

    # TODO: decide which bundle Alice gets, and work out how to read her message.
    # For now she gets the bundle that Bob made, and only Bob can open her message.
    reply = oracle.send_bundle(bob)
    if not reply["accepted"]:
        print("Alice refused the bundle:", reply["reason"])
        return b""

    for name in ("IK_A", "EK_A", "iv", "ciphertext"):
        print(name, reply[name].hex())
    return reply["ciphertext"]

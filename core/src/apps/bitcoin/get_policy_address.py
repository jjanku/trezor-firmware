from typing import TYPE_CHECKING
from ubinascii import unhexlify

from .keychain import with_keychain

if TYPE_CHECKING:
    from trezor.messages import Address, GetPolicyAddress

    from apps.common.coininfo import CoinInfo
    from apps.common.keychain import Keychain


@with_keychain
async def get_policy_address(
    msg: GetPolicyAddress, keychain: Keychain, coin: CoinInfo
) -> Address:
    from ubinascii import hexlify

    from trezor import protobuf
    from trezor.crypto import bip32, hashlib, hmac
    from trezor.messages import Address
    from trezor.ui.layouts import show_address
    from trezor.wire import DataError

    from .addresses import encode_bech32_address
    from .miniscript import Parser, for_each_key

    key = keychain.derive_slip21([b"SLIP-0019", b"Trezor-Policy"]).key()

    new_buffer = bytearray(protobuf.encoded_length(msg.policy))
    protobuf.encode(new_buffer, msg.policy)
    encoded_policy = bytes(new_buffer)
    policy_mac = hmac(hmac.SHA256, key, encoded_policy).digest()

    if policy_mac != msg.mac:
        raise DataError("Invalid MAC")

    root = Parser(coin, msg.policy.template).parse()

    def _fix_key(key):
        key.xpub = msg.policy.xpubs[key.alias]
        # this only makes sense if aliases are not repeated in template or
        # if repeated aliases in the template are followed by the same
        # recv&change / index spec
        if isinstance(key.change, tuple):
            key.change = key.change[msg.changes[key.alias]]
        if key.index is None:
            key.index = msg.indices[key.alias]

    for_each_key(root, _fix_key)

    script = bytearray()
    root.lower(script)
    print(f"script: {hexlify(script)}")

    # Hash the witness script with SHA256
    witness_script_hash = hashlib.sha256(script).digest()

    # Create P2WSH address
    assert coin.bech32_prefix is not None
    address = encode_bech32_address(coin.bech32_prefix, 0, witness_script_hash)

    if msg.show_display:
        await show_address(
            address,
            title=msg.policy.name,
            network=coin.coin_name,
            br_name="/bitcoin/miniscript/get_policy_address",
        )

    return Address(address=address)

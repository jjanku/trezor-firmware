from typing import TYPE_CHECKING

from .keychain import with_keychain

if TYPE_CHECKING:
    from trezor.messages import Policy, PolicyRegistration

    from apps.common.coininfo import CoinInfo
    from apps.common.keychain import Keychain


@with_keychain
async def register_policy(
    msg: Policy, keychain: Keychain, coin: CoinInfo
) -> PolicyRegistration:
    from trezor import protobuf
    from trezor.crypto import hmac
    from trezor.messages import PolicyRegistration
    from trezor.ui.layouts import confirm_action, confirm_value

    from .miniscript import Parser

    root = Parser(coin, msg.template).parse()
    # show simplified version of the miniscript
    policy = root.lift()

    await confirm_action(
        "/bitcoin/miniscript/register_policy",
        "Inheritance wallet setup",
        action=f"Review and register the wallet's policy: {msg.name}",
        extra_menu_items=[("Wallet descriptor", policy)],
    )

    for i, xpub in enumerate(msg.xpubs):
        await confirm_value(
            f"Key @{i}",
            xpub,
            "",
            "/bitcoin/miniscript/register_policy",
        )

    key = keychain.derive_slip21([b"SLIP-0019", b"Trezor-Policy"]).key()

    new_buffer = bytearray(protobuf.encoded_length(msg))
    protobuf.encode(new_buffer, msg)
    encoded_policy = bytes(new_buffer)
    policy_mac = hmac(hmac.SHA256, key, encoded_policy).digest()

    return PolicyRegistration(mac=policy_mac)

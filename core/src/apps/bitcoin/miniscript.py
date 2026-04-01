from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from enum import IntEnum
    from typing import Callable, TypeVar

    from apps.common.coininfo import CoinInfo

    T = TypeVar("T")
else:
    IntEnum = object

from . import opcodes as op
from .writers import write_op_push


class ParseError(Exception):
    pass


class Token(IntEnum):
    EOF = 0

    # string of letters, numbers, _, '
    ID = 1

    # miniscript special symbols
    LPAR = 3
    RPAR = 4
    COMMA = 5
    COLON = 6

    # key special symbols
    LBRKT = 7
    RBRKT = 8
    LANGL = 9
    RANGL = 10
    SEMI = 11
    SLASH = 12
    WILD = 13
    ALIAS = 14


# The two functions below are missing in upython


def _isalnum(char: str) -> bool:
    return char.isalpha() or char.isdigit()


def _extend(buf: bytearray, iter):
    buf.extend(bytes(iter))


_special2token = {
    "(": Token.LPAR,
    ")": Token.RPAR,
    ",": Token.COMMA,
    ":": Token.COLON,
    "[": Token.LBRKT,
    "]": Token.RBRKT,
    "<": Token.LANGL,
    ">": Token.RANGL,
    ";": Token.SEMI,
    "/": Token.SLASH,
    "*": Token.WILD,
    "@": Token.ALIAS,
}


class Tokenizer:

    def __init__(self, data: str):
        self.data = data
        self.pos = 0

    def _find_next(self) -> tuple[Token, int, int]:
        start = self.pos

        while start < len(self.data) and self.data[start].isspace():
            start += 1

        if start >= len(self.data):
            return Token.EOF, start, start

        end = start + 1
        char = self.data[start]

        if char in _special2token:
            token = _special2token[char]
        elif _isalnum(char):
            token = Token.ID
            while end < len(self.data) and (
                _isalnum(self.data[end]) or self.data[end] in "_'"
            ):
                end += 1
        else:
            raise ParseError

        return token, start, end

    def peak(self) -> tuple[Token, str]:
        # TODO: could store the result for better efficiency
        token, start, end = self._find_next()
        return token, self.data[start:end]

    def next(self) -> tuple[Token, str]:
        token, start, end = self._find_next()
        self.pos = end
        return token, self.data[start:end]

    def match(self, expected: Token) -> str:
        actual, chunk = self.next()
        if actual != expected:
            raise ParseError
        return chunk


class Parser:

    def __init__(self, coin: CoinInfo, data: str):
        self.tokenizer = Tokenizer(data)
        self.coin = coin

    def _parse_num(self) -> int:
        chunk = self.tokenizer.match(Token.ID)
        return int(chunk)

    def _parse_hex(self) -> bytes:
        from ubinascii import unhexlify

        chunk = self.tokenizer.match(Token.ID)
        return unhexlify(chunk)

    def _parse_key(self) -> "Key":
        token, _ = self.tokenizer.next()

        if token == Token.LBRKT:
            # key origin, ignore for now
            while token != Token.RBRKT:
                token, _ = self.tokenizer.next()
            token, _ = self.tokenizer.next()

        if token != Token.ALIAS:
            raise ParseError

        alias = self._parse_num()

        self.tokenizer.match(Token.SLASH)

        token, chunk = self.tokenizer.next()
        if token == Token.LANGL:
            recv = self._parse_num()
            self.tokenizer.match(Token.SEMI)
            change = self._parse_num()
            self.tokenizer.match(Token.RANGL)
            change = (recv, change)
        elif token == Token.ID:
            change = int(chunk)
        else:
            raise ParseError

        self.tokenizer.match(Token.SLASH)

        token, chunk = self.tokenizer.next()
        if token == Token.WILD:
            index = None
        elif token == Token.ID:
            index = int(chunk)
        else:
            raise ParseError

        return Key(self.coin, alias, None, change, index)

    def _parse_args(self, n: int | None, parse_func: Callable[[], T]) -> list[T]:
        exprs = []
        assert n is None or n >= 1

        while True:
            exprs.append(parse_func())
            if n is not None:
                n -= 1
                if n == 0:
                    return exprs
            else:
                if self.tokenizer.peak()[0] != Token.COMMA:
                    return exprs
            self.tokenizer.match(Token.COMMA)

    def _parse_expr(self) -> "Node":
        token, chunk = self.tokenizer.next()

        if token != Token.ID:
            raise ParseError

        if chunk == "0" or chunk == "1":
            return BoolNode(bool(chunk == "1"))

        next, _ = self.tokenizer.peak()

        if next == Token.COLON:
            self.tokenizer.next()
            return WrapperNode(chunk, self._parse_expr())

        self.tokenizer.match(Token.LPAR)

        if chunk in ["pk_k", "pk_h", "pk", "pkh"]:
            key = self._parse_key()
            node = KeyNode(chunk, key)
        elif chunk in ["older", "after"]:
            time = self._parse_num()
            node = TimeNode(chunk, time)
        elif chunk in _hash2op:
            hash = self._parse_hex()
            node = HashNode(chunk, hash)
        elif chunk in _bin2ops:
            children = self._parse_args(2, self._parse_expr)
            node = LogicalNode(chunk, children)
        elif chunk == "andor":
            children = self._parse_args(3, self._parse_expr)
            node = LogicalNode(chunk, children)
        elif chunk == "thresh":
            k = self._parse_num()
            self.tokenizer.match(Token.COMMA)
            children = self._parse_args(None, self._parse_expr)
            node = LogicalNode(chunk, children, k)
        elif chunk in ["multi", "multi_a"]:
            k = self._parse_num()
            self.tokenizer.match(Token.COMMA)
            children = self._parse_args(None, self._parse_key)
            node = MultiNode(chunk, children, k)
        else:
            raise ParseError

        self.tokenizer.match(Token.RPAR)

        return node

    def parse(self) -> "Node":
        root = self._parse_expr()
        self.tokenizer.match(Token.EOF)
        return root


def _byte_len(n: int) -> int:
    length = 0
    while True:
        n >>= 8
        length += 1
        if n == 0:
            return length


def write_num(buf: bytearray, n: int):
    assert n >= 0
    if n == 0:
        buf.append(op.OP_0)
    elif n <= 16:
        buf.append(op.OP_1 + n - 1)
    else:
        length = _byte_len(n)
        data = n.to_bytes(length, "little")
        if data[-1] >> 7:
            length += 1
            data = data + b"\x00"
        write_op_push(buf, length)
        buf.extend(data)


class Node:

    def lower(self, buf: bytearray): ...

    def lift(self) -> str: ...

    def traverse(self, func: Callable[["Node"], None]):
        # default impl for terminal nodes
        func(self)


class BoolNode(Node):
    def __init__(self, value: bool):
        super().__init__()
        self.value = value

    def lower(self, buf):
        buf.append(op.OP_1 if self.value else op.OP_0)

    def lift(self):
        return str(self.value)


_wrap2ops = {
    "a": ((op.OP_TOALTSTACK,), (op.OP_FROMALTSTACK,)),
    "s": ((op.OP_SWAP,), ()),
    "c": ((), (op.OP_CHECKSIG,)),
    "t": ((), (op.OP_1,)),
    "d": ((op.OP_DUP, op.OP_IF), (op.OP_ENDIF,)),
    "j": ((op.OP_SIZE, op.OP_0NOTEQUAL, op.OP_IF), (op.OP_ENDIF,)),
    "n": ((), (op.OP_0NOTEQUAL,)),
    "l": ((op.OP_IF, op.OP_0, op.OP_ELSE), (op.OP_ENDIF,)),
    "u": ((op.OP_IF,), (op.OP_ELSE, op.OP_0, op.OP_ENDIF)),
}

_op2verify = {
    op.OP_CHECKSIG: op.OP_CHECKSIGVERIFY,
    op.OP_EQUAL: op.OP_EQUALVERIFY,
    op.OP_CHECKMULTISIG: op.OP_CHECKMULTISIGVERIFY,
    op.OP_NUMEQUAL: op.OP_NUMEQUALVERIFY,
}


class WrapperNode(Node):
    def __init__(self, type: str, child: Node):
        super().__init__()
        self.type = type
        self.child = child

    def _lower(self, buf: bytearray, type: str):
        if type == "":
            self.child.lower(buf)
            return

        char, type = type[0], type[1:]

        if char in _wrap2ops:
            pre, post = _wrap2ops[char]
            _extend(buf, pre)
            self._lower(buf, type)
            _extend(buf, post)
        elif char == "v":
            self._lower(buf, type)
            if buf[-1] in _op2verify:
                buf[-1] = _op2verify[buf[-1]]
            else:
                buf.append(op.OP_VERIFY)
        else:
            raise ValueError

    def lower(self, buf):
        self._lower(buf, self.type)

    def lift(self):
        return self.child.lift()

    def traverse(self, func: Callable[["Node"], None]):
        self.child.traverse(func)
        func(self)


_hash2op = {
    "sha256": op.OP_SHA256,
    "hash256": op.OP_HASH256,
    "ripemd160": op.OP_RIPEMD160,
    "hash160": op.OP_HASH160,
}

_bin2ops = {
    "and_v": ((), (), ()),
    "and_b": ((), (), (op.OP_BOOLAND,)),
    "or_b": ((), (), (op.OP_BOOLOR,)),
    "or_c": ((), (op.OP_NOTIF,), (op.OP_ENDIF,)),
    "or_d": ((), (op.OP_IFDUP, op.OP_NOTIF), (op.OP_ENDIF,)),
    "or_i": ((op.OP_IF,), (op.OP_ELSE,), (op.OP_ENDIF,)),
}


class FragmentNode(Node):
    def __init__(self, type: str):
        super().__init__()
        self.type = type

    def lift(self, args: object, type: str | None = None) -> str:
        return f"{type if type is not None else self.type}({args})"


class Key:
    def __init__(
        self,
        coin: CoinInfo,
        alias: int,
        xpub: str | None,
        change: int | tuple[int, int],
        index: int | None,
    ):
        self.coin = coin
        self.alias = alias
        self.xpub = xpub
        self.change = change
        self.index = index

    def lower(self, buf: bytearray, hash: bool = False):
        from trezor.crypto import bip32

        from .addresses import ecdsa_hash_pubkey

        xpub_version = 0x0488B21E if self.coin.coin_name == "Bitcoin" else 0x043587CF
        if self.xpub is None:
            raise ValueError
        node = bip32.deserialize_public(self.xpub, xpub_version, self.coin.curve_name)
        if type(self.change) is not int:
            raise ValueError
        node.derive(self.change, True)
        if self.index is None:
            raise ValueError
        node.derive(self.index, True)
        data = node.public_key()
        if hash:
            data = ecdsa_hash_pubkey(data, self.coin)

        write_op_push(buf, len(data))
        buf.extend(data)

    def lift(self) -> str:
        # FIXME: maybe a bad idea to ignore change & index
        return f"@{self.alias}"


class KeyNode(FragmentNode):
    def __init__(self, type: str, key: Key):
        super().__init__(type)
        self.key = key

    def lower(self, buf):
        if self.type == "pk_k":
            self.key.lower(buf)
        elif self.type == "pk_h":
            _extend(buf, (op.OP_DUP, op.OP_HASH160))
            self.key.lower(buf, hash=True)
            buf.append(op.OP_EQUALVERIFY)
        elif self.type == "pk":
            WrapperNode("c", KeyNode("pk_k", self.key)).lower(buf)
        elif self.type == "pkh":
            WrapperNode("c", KeyNode("pk_h", self.key)).lower(buf)

    def lift(self) -> str:
        return super().lift(self.key.lift(), type="pk")


class TimeNode(FragmentNode):
    def __init__(self, type: str, time: int):
        super().__init__(type)
        self.time = time

    def lower(self, buf):
        write_num(buf, self.time)

        if self.type == "older":
            buf.append(op.OP_CHECKSEQUENCEVERIFY)
        elif self.type == "after":
            buf.append(op.OP_CHECKLOCKTIMEVERIFY)

    def lift(self) -> str:
        return super().lift(self.time)


class HashNode(FragmentNode):
    def __init__(self, type: str, value: bytes):
        super().__init__(type)
        self.value = value

    def lower(self, buf):
        buf.append(op.OP_SIZE)
        write_num(buf, 0x20)
        buf.append(op.OP_EQUALVERIFY)
        buf.append(_hash2op[self.type])
        write_op_push(buf, len(self.value))
        buf.extend(self.value)
        buf.append(op.OP_EQUAL)

    def lift(self) -> str:
        from ubinascii import hexlify
        return super().lift(hexlify(self.value))


class LogicalNode(FragmentNode):
    def __init__(self, type: str, children: list[Node], thresh: int | None = None):
        super().__init__(type)
        self.children = children
        self.thresh = thresh

    def lower(self, buf):
        if self.type == "andor":
            self.children[0].lower(buf)
            buf.append(op.OP_NOTIF)
            self.children[1].lower(buf)
            buf.append(op.OP_ELSE)
            self.children[2].lower(buf)
            buf.append(op.OP_ENDIF)
        elif self.type in _bin2ops:
            pre, mid, post = _bin2ops[self.type]
            _extend(buf, pre)
            self.children[0].lower(buf)
            _extend(buf, mid)
            self.children[1].lower(buf)
            _extend(buf, post)
        elif self.type == "and_n":
            LogicalNode(
                "andor", [self.children[0], self.children[1], BoolNode(False)]
            ).lower(buf)
        elif self.type == "thresh":
            self.children[0].lower(buf)
            for child in self.children[1:]:
                child.lower(buf)
                buf.append(op.OP_ADD)
            assert self.thresh is not None
            write_num(buf, self.thresh)
            buf.append(op.OP_EQUAL)

    def lift(self) -> str:
        children = [child.lift() for child in self.children]

        if self.type == "andor":
            return f"or(and({children[0]}, {children[1]}), {children[2]})"

        args = ", ".join(children)
        if self.thresh is not None:
            args = f"{self.thresh}, {args}"
        type = self.type.split('_')[0]
        return super().lift(args, type)

    def traverse(self, func: Callable[["Node"], None]):
        for child in self.children:
            child.traverse(func)
        func(self)


class MultiNode(FragmentNode):
    def __init__(self, type: str, keys: list[Key], k: int):
        super().__init__(type)
        self.k = k
        self.keys = keys

    def lower(self, buf):
        if self.type == "multi":
            write_num(buf, self.k)
            for key in self.keys:
                key.lower(buf)
            write_num(buf, len(self.keys))
            buf.append(op.OP_CHECKMULTISIG)
        elif self.type == "multi_a":
            self.keys[0].lower(buf)
            buf.append(op.OP_CHECKSIG)
            for key in self.keys[1:]:
                key.lower(buf)
                buf.append(op.OP_CHECKSIGADD)
            write_num(buf, self.k)
            buf.append(op.OP_NUMEQUAL)

    def lift(self) -> str:
        args = ", ".join(f"pk({key.lift()})" for key in self.keys)
        return super().lift(args, type="thresh")


def for_each_key(root: Node, func: Callable[[Key], None]):
    def node_cb(node: Node):
        if type(node) is KeyNode:
            func(node.key)
        elif type(node) is MultiNode:
            for key in node.keys:
                func(key)

    root.traverse(node_cb)

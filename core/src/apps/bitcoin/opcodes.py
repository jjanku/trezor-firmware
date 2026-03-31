from micropython import const

# Push data
OP_0 = const(0x00)
OP_1 = const(0x51)

# Control Flow
OP_IF = const(0x63)
OP_NOTIF = const(0x64)
OP_ELSE = const(0x67)
OP_ENDIF = const(0x68)
OP_VERIFY = const(0x69)

# Stack Ops
OP_TOALTSTACK = const(0x6B)
OP_FROMALTSTACK = const(0x6C)
OP_IFDUP = const(0x73)
OP_DUP = const(0x76)
OP_SWAP = const(0x7C)

# Strings
OP_SIZE = const(0x82)

# Bitwise logic
OP_EQUAL = const(0x87)
OP_EQUALVERIFY = const(0x88)

# Numeric
OP_0NOTEQUAL = const(0x92)
OP_ADD = const(0x93)
OP_BOOLAND = const(0x9A)
OP_BOOLOR = const(0x9B)
OP_NUMEQUAL = const(0x9C)
OP_NUMEQUALVERIFY = const(0x9D)

# Crypto
OP_RIPEMD160 = const(0xA6)
OP_SHA256 = const(0xA8)
OP_HASH160 = const(0xA9)
OP_HASH256 = const(0xAA)

OP_CHECKSIG = const(0xAC)
OP_CHECKSIGVERIFY = const(0xAD)
OP_CHECKMULTISIG = const(0xAE)
OP_CHECKMULTISIGVERIFY = const(0xAF)

# Other
OP_CHECKLOCKTIMEVERIFY = const(0xB1)
OP_CHECKSEQUENCEVERIFY = const(0xB2)
OP_CHECKSIGADD = const(0xBA)

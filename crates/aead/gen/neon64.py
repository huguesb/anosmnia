#!/usr/bin/env python3
"""Generates src/neon64.s. Run: crates/aead/gen/neon64.py > crates/aead/src/neon64.s

As in neon.py, the kernel computes four ChaCha20 blocks side by side in vector registers (one
state word per register, one block per lane), while the integer side runs Poly1305, two blocks
per double round of ChaCha20. Here all of the state fits into the registers, and a block of the
MAC takes only seven multiplications, 64x64->128 bits in pairs.

It is made for the Cortex-A53, which issues up to two instructions per cycle, in order, but
only one of them for 128-bit vectors. So the integer instructions are spread evenly between
those for vectors. The four quarter rounds advance together, so no result is needed at once.

Measured on an MT7622 at 1.35 GHz, for 256 bytes with 16 blocks of the MAC: 1713 cycles. The
cipher alone takes 1331 of them, and the MAC alone would take 757. With the integer instructions
in pairs it is 1936, and with all of them after the vector ones 2032. A rotation by 8 with two
shifts costs 80 more than with "tbl".

Correctness does not depend on any of this.
"""
import sys

ROWS = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]]
DIAGONALS = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]]
# v0-v15: the state. v16-v19: for a moment. v20: the bytes for a rotation by 8.


def quarters(four):
    out = []
    each = lambda f: out.extend(f(i, *q) for i, q in enumerate(four))
    for bits, first in ((12, True), (7, False)):
        each(lambda i, a, b, c, d: f"add v{a}.4s, v{a}.4s, v{b}.4s")
        each(lambda i, a, b, c, d: f"eor v{d}.16b, v{d}.16b, v{a}.16b")
        each(lambda i, a, b, c, d: f"rev32 v{d}.8h, v{d}.8h" if first else f"tbl v{d}.16b, {{v{d}.16b}}, v20.16b")
        each(lambda i, a, b, c, d: f"add v{c}.4s, v{c}.4s, v{d}.4s")
        each(lambda i, a, b, c, d: f"eor v{16 + i}.16b, v{b}.16b, v{c}.16b")
        each(lambda i, a, b, c, d: f"shl v{b}.4s, v{16 + i}.4s, #{bits}")
        each(lambda i, a, b, c, d: f"sri v{b}.4s, v{16 + i}.4s, #{32 - bits}")
    return out


# x3: input. x4, x5, x6: h. x7, x8: r. x9: s = 5/4 of the upper half of r, whose lowest two
# bits are clear. x10-x17: for a moment.
MAC = """ldp x10, x11, [x3], #16
adds x4, x4, x10
adcs x5, x5, x11
adc x6, x6, x19
mul x10, x4, x7
umulh x11, x4, x7
mul x12, x5, x9
umulh x13, x5, x9
mul x14, x4, x8
umulh x15, x4, x8
adds x10, x10, x12
mul x16, x5, x7
adc x11, x11, x13
umulh x17, x5, x7
mul x12, x6, x9
mul x13, x6, x7
adds x14, x14, x16
adc x15, x15, x17
adds x14, x14, x12
adc x15, x15, xzr
adds x5, x14, x11
adc x6, x13, x15
and x12, x6, #-4
add x12, x12, x6, lsr #2
and x6, x6, #3
adds x4, x10, x12
adcs x5, x5, xzr
adc x6, x6, xzr""".splitlines()


def weave(vector, integer):
    """Both in their own order, the shorter list spread evenly."""
    out, done = [], 0
    for n, ins in enumerate(vector, 1):
        out.append(ins)
        want = n * len(integer) // len(vector)
        out += integer[done:want]
        done = want
    return out


def show(lines):
    for line in lines:
        print(f"    {line}")


def function(name, comment, body):
    print(f"\n// {comment}\n    .balign 32\n    .global {name}\n    .type   {name}, %function\n{name}:")
    show(body)
    print(f"    .size   {name}, . - {name}")


LOAD_MAC = ["ldp x7, x8, [x0, #64]", "add x9, x8, x8, lsr #2", "ldur x4, [x0, #92]", "ldur x5, [x0, #100]",
            "ldr w6, [x0, #108]", "mov x19, #1"]
STORE_MAC = ["stur x4, [x0, #92]", "stur x5, [x0, #100]", "str w6, [x0, #108]"]
# What is left of the keys.
CLEAR = [f"mov x{n}, xzr" for n in (*range(4, 18),)]


def batch():
    double = quarters(ROWS) + quarters(DIAGONALS)
    out = ["stp x29, x30, [sp, #-96]!", "mov x29, sp", "str x19, [sp, #16]"]
    out += [f"stp d{n}, d{n + 1}, [sp, #{32 + 8 * (n - 8)}]" for n in (8, 10, 12, 14)]
    out += LOAD_MAC[:-1] + ["mov x19, #1", "mov w18, w3", "mov x3, x2", "mov w2, w18"]
    out += ["adrp x10, .Lconstants", "add x10, x10, :lo12:.Lconstants", "ldp q20, q21, [x10]",
            "ldp q24, q25, [x0]", "ldp q26, q27, [x0, #32]"]
    for row in range(4):
        out += [f"dup v{4 * row + i}.4s, v{24 + row}.s[{i}]" for i in range(4)]
    out += ["add v12.4s, v12.4s, v21.4s", "cbz w2, 2f", ".balign 16", "1:"]
    out += weave(double, MAC + MAC)
    out += ["subs w2, w2, #1", "b.ne 1b", *STORE_MAC, "2:", "mov w2, #10", "subs w2, w2, w18", "b.eq 4f", ".balign 16", "3:"]
    out += double
    out += ["subs w2, w2, #1", "b.ne 3b", "4:"]
    # From one word of all blocks per register to four words of one block.
    for r in range(4):
        a, b, c, d = range(4 * r, 4 * r + 4)
        out += [f"zip1 v16.4s, v{a}.4s, v{b}.4s", f"zip2 v17.4s, v{a}.4s, v{b}.4s", f"zip1 v18.4s, v{c}.4s, v{d}.4s",
                f"zip2 v19.4s, v{c}.4s, v{d}.4s", f"zip1 v{a}.2d, v16.2d, v18.2d", f"zip2 v{b}.2d, v16.2d, v18.2d",
                f"zip1 v{c}.2d, v17.2d, v19.2d", f"zip2 v{d}.2d, v17.2d, v19.2d"]
    # Block n has word row r in v(4r + n). Add the state, whose counter grows by n.
    out += ["movi v22.4s, #0", "mov w10, #1"]
    for n in range(4):
        out += [f"add v{4 * r + n}.4s, v{4 * r + n}.4s, v{24 + r}.4s" for r in range(4)]
        if n < 3:
            out += ["mov v22.s[0], w10"] if n == 0 else []
            out += ["add v27.4s, v27.4s, v22.4s"]
    for n in range(4):
        at = 64 * n
        out += [f"ldp q16, q17, [x1, #{at}]", f"ldp q18, q19, [x1, #{at + 32}]"]
        out += [f"eor v{16 + r}.16b, v{16 + r}.16b, v{4 * r + n}.16b" for r in range(4)]
        out += [f"stp q16, q17, [x1, #{at}]", f"stp q18, q19, [x1, #{at + 32}]"]
    out += CLEAR
    out += [f"ldp d{n}, d{n + 1}, [sp, #{32 + 8 * (n - 8)}]" for n in (8, 10, 12, 14)]
    out += ["ldr x19, [sp, #16]", "ldp x29, x30, [sp], #96", "ret"]
    return out


print("""// Generated by gen/neon64.py. Do not edit.
// ARMv8-A with vectors, which the code around this does without. All loads from the caller's
// memory tolerate any alignment, given SCTLR.A = 0 and Normal memory. No branch and no
// address depends on secrets.
    .arch   armv8-a+simd
    .section .rodata.aead_neon, "a", %progbits
    .balign 16
.Lconstants:
    .byte   3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    .word   0, 1, 2, 3
    .section .text.aead_neon, "ax", %progbits""")

function("aead_neon_batch", """void aead_neon_batch(ctx *x0, u8 buf[256] x1, const u8 *mac x2, u32 n w3)
// XORs four keystream blocks into buf and, while doing so, absorbs 2 * n Poly1305 blocks from
// mac (n <= 10). They are read before buf is written.""", batch())
function("aead_neon_poly", "void aead_neon_poly(ctx *x0, const u8 *mac x1, size_t blocks x2), blocks > 0",
         ["str x19, [sp, #-16]!", "mov x3, x1", *LOAD_MAC, ".balign 16", "1:", *MAC, "subs x2, x2, #1", "b.ne 1b",
          *STORE_MAC, *CLEAR, "ldr x19, [sp], #16", "ret"])
function("aead_neon_xor", "void aead_neon_xor(u8 *dst x0, const u8 *src x1, size_t blocks16 x2), > 0",
         ["1:", "ldr q16, [x0]", "ldr q17, [x1], #16", "eor v16.16b, v16.16b, v17.16b", "str q16, [x0], #16",
          "subs x2, x2, #1", "b.ne 1b", "ret"])
function("aead_neon_zero", "void aead_neon_zero(void *p x0, size_t blocks32 x1), p aligned to 16, > 0",
         ["1:", "stp xzr, xzr, [x0], #16", "stp xzr, xzr, [x0], #16", "subs x1, x1, #1", "b.ne 1b", "ret"])
function("aead_neon_words", "void aead_neon_words(u32 *dst x0, const u8 *src x1, size_t n x2), n > 0",
         ["1:", "ldr w3, [x1], #4", "subs x2, x2, #1", "str w3, [x0], #4", "b.ne 1b", "mov w3, wzr", "ret"])
function("aead_neon_prefetch", """void aead_neon_prefetch(const void *p x0, size_t lines x1), > 0
// The caller counts lines of 32 bytes, of which two are one here.""",
         ["1:", "prfm pldl1keep, [x0]", "add x0, x0, #64", "subs x1, x1, #2", "b.hi 1b", "ret"])
function("aead_neon_wipe", """void aead_neon_wipe(void): clears the vector registers that a callee may change. The batch
// function restores d8-d15, whose upper halves get cleared here too.""",
         [*(f"movi v{n}.2d, #0" for n in (*range(8), *range(16, 32))), *(f"mov v{n}.d[1], xzr" for n in range(8, 16)), "ret"])

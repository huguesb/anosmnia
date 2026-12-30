#!/usr/bin/env python3
"""Generates src/neon.s. Run: crates/aead/gen/neon.py > crates/aead/src/neon.s

The kernel computes four ChaCha20 blocks side by side in NEON registers (one
state word per register, one block per lane). At the same time the integer
pipeline runs Poly1305 with 32x32->64 bit multiplies, two blocks per ChaCha20
double round. On the Cortex-A9 the integer side has two out-of-order issue
slots while NEON issues one instruction per cycle in order, so the MAC mostly
uses slots NEON cannot.

NEON instructions are reordered by a list scheduler using the numbers below,
which reproduce micro-benchmarks run on an Armada 385 (Cortex-A9 r4p1):

- One NEON instruction issues per cycle; vsri, vtrn and 128-bit loads and
  stores take two.
- After a 128-bit store the next NEON memory access waits until five cycles
  have passed, eleven after a 256-bit one. So spills are single registers, kept
  apart by arithmetic.
- Integer add and logic instructions issue beside NEON for free. Every integer load costs
  NEON about a cycle, and so do most multiplications, also where NEON waits for a result.
  Inside a batch, a MAC block costs about 8 cycles.
- vsra issues in one cycle, not two like vsri, but its result comes three cycles later. As
  long as only two quarter rounds overlap, vshl and vsra gain nothing: with the best four of
  200 schedules, a packet took between 0.3% less and 0.5% more time than now.

Correctness does not depend on any of this; bench-hw measures the result.
"""
import random
import re
import sys

# Cycles from a 128-bit store to the next NEON memory access.
STORE_GAP = 5
# kind: (issue cycles, source stage, result stage)
TIMING = {
    "vadd": (1, 2, 3),
    "veor": (1, 2, 3),
    "vrev": (1, 1, 2),
    "vshl": (1, 1, 3),
    "vsri": (2, 1, 2),
    "vdup": (1, 1, 2),
    "vtrn": (2, 1, 3),
    "vswp": (1, 1, 2),
    "vld1": (2, 1, 3),
    "vst1": (2, 1, 1),
    "int": (0, 1, 1),
}


def dregs(name):
    n = int(name[1:])
    return {f"d{2 * n}", f"d{2 * n + 1}"} if name[0] == "q" else {name}


class Ins:
    def __init__(self, text):
        self.text = text
        op, rest = text.split(None, 1)
        kind = op[:4] if op[:4] in TIMING else "int"
        self.cost, self.src, self.res = TIMING[kind]
        regs = re.findall(r"\b(?:q\d+|d\d+|r\d+|lr|sp)\b", rest)
        neon = [r for r in regs if r[0] in "qd"]
        gpr = [r for r in regs if r[0] not in "qd"]
        expand = lambda rs: set().union(*[dregs(r) for r in rs]) if rs else set()
        self.gdefs = set()
        if kind == "vld1":
            self.defs, self.uses = expand(neon), set(gpr)
        elif kind == "vst1":
            self.defs, self.uses = set(), expand(neon) | set(gpr)
        elif kind in ("vtrn", "vswp"):
            self.defs = expand(neon)
            self.uses = set(self.defs)
        elif kind == "vsri":
            self.defs, self.uses = expand(neon[:1]), expand(neon)
        elif kind == "int":
            self.defs, self.uses = {gpr[0]}, set(gpr[1:])
        else:
            self.defs, self.uses = expand(neon[:1]), expand(neon[1:]) | set(gpr)
        if kind in ("vld1", "vst1") and ("]!" in text or "], " in text):
            self.gdefs = {gpr[0]}  # post-indexed base
        self.kind = kind
        self.mem = kind in ("vld1", "vst1") and "lr" in gpr  # spill slots


def schedule(texts, ready=None, noise=None):
    """Returns ([(cycle, text)], cycles, ready times relative to the end).
    `noise` disturbs the priorities, for `search`."""
    ins = [Ins(t) for t in texts]
    n = len(ins)
    preds = [[] for _ in ins]
    for j, b in enumerate(ins):
        for i in range(j):
            a = ins[i]
            lat = None
            if a.defs & b.uses:
                lat = 3 if a.kind == "vsri" else max(a.cost, a.res - b.src + a.cost)
            elif a.gdefs & (b.uses | b.gdefs | b.defs) or (a.uses | a.defs) & (b.defs | b.gdefs):
                lat = a.cost
            if a.mem and b.mem:
                lat = max(lat or 0, a.cost)
            if lat is not None:
                preds[j].append((i, lat))
    succs = [[] for _ in ins]
    for j, ps in enumerate(preds):
        for i, lat in ps:
            succs[i].append((j, lat))
    height = [0] * n
    for i in reversed(range(n)):
        height[i] = max([lat + height[j] for j, lat in succs[i]], default=ins[i].cost)
    if noise:
        height = [h + noise.uniform(0, 12) for h in height]
    earliest = [0] * n
    for i, a in enumerate(ins):
        if ready:
            for r in a.uses:
                earliest[i] = max(earliest[i], ready.get(r, 0) - a.src)
    left = [len(p) for p in preds]
    todo = {i for i in range(n) if left[i] == 0}
    out, cycle, avail = [], 0, {}
    port = (ready or {}).get("port", 0)  # when the memory port is free

    def start(i):
        return max(earliest[i], port if ins[i].kind in ("vld1", "vst1") else 0)

    while todo:
        can = [i for i in todo if start(i) <= cycle]
        if not can:
            cycle = min(start(i) for i in todo)
            continue
        i = max(can, key=lambda k: (height[k], -k))
        todo.remove(i)
        out.append((cycle, ins[i].text))
        for r in ins[i].defs:
            avail[r] = cycle + ins[i].cost + ins[i].res
        for j, lat in succs[i]:
            earliest[j] = max(earliest[j], cycle + lat)
            left[j] -= 1
            if left[j] == 0:
                todo.add(j)
        if ins[i].kind == "vst1":
            port = cycle + STORE_GAP
        cycle += ins[i].cost
    avail["port"] = port
    return out, cycle, {r: t - cycle for r, t in avail.items()}


# ---- ChaCha20: x0..x7 in q0..q7, x12..x15 in q12..q15, two of x8..x11 in
# q8/q9, the other two in the spill slots; q10/q11 are scratch.


def quarter(a, b, c, d, t):
    a, b, c, d, t = (f"q{r}" for r in (a, b, c, d, t))
    return [
        f"vadd.i32 {a}, {a}, {b}",
        f"veor {d}, {d}, {a}",
        f"vrev32.16 {d}, {d}",
        f"vadd.i32 {c}, {c}, {d}",
        f"veor {t}, {b}, {c}",
        f"vshl.i32 {b}, {t}, #12",
        f"vsri.32 {b}, {t}, #20",
        f"vadd.i32 {a}, {a}, {b}",
        f"veor {t}, {d}, {a}",
        f"vshl.i32 {d}, {t}, #8",
        f"vsri.32 {d}, {t}, #24",
        f"vadd.i32 {c}, {c}, {d}",
        f"veor {t}, {b}, {c}",
        f"vshl.i32 {b}, {t}, #7",
        f"vsri.32 {b}, {t}, #25",
    ]


DOUBLE_ROUND = (
    quarter(0, 4, 8, 12, 10)
    + quarter(1, 5, 9, 13, 11)
    + [
        "vst1.64 {d16-d17}, [lr:128]!",
        "vst1.64 {d18-d19}, [lr:128]!",
        "vld1.64 {d16-d17}, [lr:128]!",
        "vld1.64 {d18-d19}, [lr:128]",
        "sub lr, lr, #16",
    ]
    + quarter(2, 6, 8, 14, 10)
    + quarter(3, 7, 9, 15, 11)
    + quarter(0, 5, 8, 15, 10)
    + quarter(1, 6, 9, 12, 11)
    + [
        "vst1.64 {d16-d17}, [lr:128]!",
        "vst1.64 {d18-d19}, [lr:128]",
        "sub lr, lr, #48",
        "vld1.64 {d16-d17}, [lr:128]!",
        "vld1.64 {d18-d19}, [lr:128]",
        "sub lr, lr, #16",
    ]
    + quarter(2, 7, 8, 13, 10)
    + quarter(3, 4, 9, 14, 11)
)

# ---- Poly1305, radix 2^32. r4..r8 = h, r0 = input.
# d0 = r1:r2, d1 = r3:r9, d2 = r9:r2 after the first carry, d3 = r10:r11.
# Every load costs NEON a cycle, so each r and s word (s = r + r/4) stays for all of its
# products, in registers that have no other use at the time: six loads instead of eleven.
R = {"r0": 64, "r1": 68, "r2": 72, "r3": 76, "s1": 80, "s2": 84, "s3": 88}

POLY_BLOCK = [
    "ldr r1, [r0]",
    "ldr r2, [r0, #4]",
    "ldr r3, [r0, #8]",
    "ldr r9, [r0, #12]",
    "adds r4, r4, r1",
    "adcs r5, r5, r2",
    f"ldrd r10, r11, [sp, #{R['r0']}]",  # r0, r1
    "adcs r6, r6, r3",
    "adcs r7, r7, r9",
    "adc r8, r8, #1",
    "umull r1, r2, r4, r10",
    f"ldr r12, [sp, #{R['s3']}]",
    "umull r3, r9, r5, r10",
    "add r0, r0, #16",
    "umlal r3, r9, r4, r11",
    f"ldrd r10, r11, [sp, #{R['s1']}]",  # s1, s2
    "umlal r1, r2, r5, r12",
    "umlal r3, r9, r6, r12",
    "umlal r1, r2, r6, r11",
    "umlal r3, r9, r7, r11",
    "umlal r1, r2, r7, r10",
    "umlal r3, r9, r8, r10",
    "adds r3, r3, r2",
    "mov r2, #0",
    "adc r9, r9, #0",
    "umlal r9, r2, r8, r11",
    "umlal r9, r2, r7, r12",
    "umull r10, r11, r8, r12",
    f"ldr r12, [sp, #{R['r0']}]",
    "umlal r9, r2, r6, r12",
    "umlal r10, r11, r7, r12",
    "mul r8, r12, r8",
    f"ldr r12, [sp, #{R['r1']}]",
    "umlal r9, r2, r5, r12",
    "umlal r10, r11, r6, r12",
    f"ldrd r6, r7, [sp, #{R['r2']}]",  # r2, r3
    "umlal r9, r2, r4, r6",
    "umlal r10, r11, r5, r6",
    "umlal r10, r11, r4, r7",
    "adds r10, r10, r2",
    "adc r8, r8, r11",
    "bic r12, r8, #3",
    "add r12, r12, r8, lsr #2",
    "and r8, r8, #3",
    "adds r4, r1, r12",
    "adcs r5, r3, #0",
    "adcs r6, r9, #0",
    "adcs r7, r10, #0",
    "adc r8, r8, #0",
]


def steady(texts, seed):
    """Schedule a loop body against its own previous iteration."""
    ready = None
    for _ in range(4):
        noise = random.Random(seed) if seed else None
        out, cycles, ready = schedule(texts, ready, noise)
    return out, cycles


def search(attempt, seeds):
    """The best of many disturbed schedules. Seeded, so always the same one."""
    return min((attempt(seed) for seed in range(seeds)), key=lambda r: r[1])


def merge(neon, integer):
    """Spreads the integer instructions evenly. In bunches they are slower."""
    out, k = [], 0
    for at, (_, text) in enumerate(neon):
        out.append(text)
        while k < len(integer) and k * len(neon) < (at + 1) * len(integer):
            out.append(integer[k])
            k += 1
    return out + integer[k:]


def prologue():
    out = []
    for row in range(4):
        q = [4 * row + i for i in range(4)]
        d = 2 * q[3]
        out.append(f"vld1.32 {{d{d}-d{d + 1}}}, [r0]!")
        for i in range(4):
            out.append(f"vdup.32 q{q[i]}, d{d + i // 2}[{i % 2}]")
    out += [
        "vst1.64 {d20-d21}, [r2:128]!",
        "vst1.64 {d22-d23}, [r2:128]",
        "vld1.32 {d20-d21}, [r3:128]",
        "vadd.i32 q12, q12, q10",
    ]
    return out


def epilogue():
    # r0 = state, r1 = load pointer, r2 = store pointer, r3 = 64, lr = slot 1
    def group(rows, temp, block):
        a, b, c, d = rows
        out = [
            f"vtrn.32 q{a}, q{b}",
            f"vtrn.32 q{c}, q{d}",
            f"vswp d{2 * a + 1}, d{2 * c}",
            f"vswp d{2 * b + 1}, d{2 * d}",
            f"vld1.32 {{d{2 * temp[0]}-d{2 * temp[0] + 1}}}, [r0]!",
        ]
        out += [f"vadd.i32 q{r}, q{r}, q{temp[0]}" for r in rows]
        for i, r in enumerate(rows):
            t = temp[(i + 1) % len(temp)]
            out += [
                f"vld1.8 {{d{2 * t}-d{2 * t + 1}}}, [r1], r3",
                f"veor q{r}, q{r}, q{t}",
                f"vst1.8 {{d{2 * r}-d{2 * r + 1}}}, [r2], r3",
            ]
        if block < 3:
            out += ["sub r1, r1, #240", "sub r2, r2, #240"]
        return out

    return (
        group([0, 1, 2, 3], [10, 11], 0)
        + group([4, 5, 6, 7], [0, 1, 2, 3], 1)
        + ["vld1.64 {d20-d23}, [lr:128]", "vld1.32 {d2-d3}, [r12:128]", "vadd.i32 q12, q12, q1"]
        + group([8, 9, 10, 11], [0, 2, 3, 4], 2)
        + group([12, 13, 14, 15], [0, 2, 3, 4], 3)
    )


def emit(lines):
    print("\n".join("    " + line for line in lines))


def texts(s):
    return [t for _, t in s]


# The fastest on the router of the 18 that looked best among the first 120. They differ by 1%,
# which the model does not see.
rounds, round_cycles = steady(DOUBLE_ROUND, 91)
pro, pro_cycles, _ = schedule(prologue())
epi, epi_cycles, _ = search(
    lambda seed: schedule(epilogue(), None, random.Random(seed) if seed else None), 300)
total = pro_cycles + 10 * round_cycles + epi_cycles
print(f"model: double round {round_cycles}, batch {total} cycles, "
      f"{total / 256:.2f} per byte", file=sys.stderr)

print("""@ Generated by gen/neon.py. Do not edit.
@ ARMv7-A with NEON (no VFPv4, no integer divide): runs on a Cortex-A9.
@ All loads from caller memory tolerate any alignment, given SCTLR.A = 0 and
@ Normal memory.
    .syntax unified
    .arch   armv7-a
    .fpu    neon
    .arm
    .section .text.aead_neon, "ax", %progbits

@ void aead_neon_batch(ctx *r0, u8 buf[256] r1, const u8 *mac r2, u32 n r3)
@ XORs four keystream blocks into buf and, while doing so, absorbs 2 * n
@ Poly1305 blocks from mac (n <= 10). They are read before buf is written.
@ Frame: 0 spill slots, 64 r and s, 92 loop count, 96 ctx, 100 buf, 104 sp,
@ 108 n, 112 address of .Lincrement.
    .balign 32
.Lincrement:
    .word   0, 1, 2, 3
    .balign 32
    .global aead_neon_batch
    .type   aead_neon_batch, %function
aead_neon_batch:
    push    {r4-r11, lr}
    vpush   {d8-d15}
    mov     r12, sp
    sub     sp, sp, #128
    bic     sp, sp, #31
    str     r12, [sp, #104]
    str     r0, [sp, #96]
    str     r1, [sp, #100]
    str     r3, [sp, #108]
    str     r3, [sp, #92]
    mov     r10, r2
    add     r4, r0, #64
    ldm     r4, {r5-r9, r11, r12}
    add     r4, sp, #64
    stm     r4, {r5-r9, r11, r12}
    add     r2, sp, #32
    adr     r3, .Lincrement
    str     r3, [sp, #112]""")
emit(texts(pro))
print("""    mov     lr, sp
    ldr     r12, [sp, #108]
    cmp     r12, #0
    beq     2f
    ldr     r12, [sp, #96]
    add     r12, r12, #92
    ldm     r12, {r4-r8}
    mov     r0, r10
    .balign 16
1:""")
emit(merge(rounds, POLY_BLOCK * 2))
print("""    ldr     r12, [sp, #92]
    subs    r12, r12, #1
    str     r12, [sp, #92]
    bne     1b
    ldr     r12, [sp, #96]
    add     r12, r12, #92
    stm     r12, {r4-r8}
2:  ldr     r12, [sp, #108]
    rsbs    r12, r12, #10
    beq     4f
    .balign 16
3:""")
emit(texts(rounds))
print("""    subs    r12, r12, #1
    bne     3b
4:  add     lr, lr, #32
    ldr     r0, [sp, #96]
    ldr     r1, [sp, #100]
    mov     r2, r1
    mov     r3, #64
    ldr     r12, [sp, #112]""")
emit(texts(epi))
print("""    ldr     r12, [sp, #104]
    vmov.i32 q8, #0
    mov     r3, sp
    vmov.i32 q9, #0
    vst1.64 {d16-d19}, [r3:128]!    @ erase spilled state, r and s
    vst1.64 {d16-d19}, [r3:128]!
    vst1.64 {d16-d19}, [r3:128]!
    mov     sp, r12
    vpop    {d8-d15}
    pop     {r4-r11, pc}
    .size   aead_neon_batch, . - aead_neon_batch

@ void aead_neon_poly(ctx *r0, const u8 *mac r1, u32 blocks r2), blocks > 0
    .balign 32
    .global aead_neon_poly
    .type   aead_neon_poly, %function
aead_neon_poly:
    push    {r4-r11, lr}
    sub     sp, sp, #100            @ words at a multiple of 8, as 9 registers are above
    str     r0, [sp, #96]
    mov     lr, r2
    mov     r10, r1
    add     r4, r0, #64
    ldm     r4, {r5-r9, r11, r12}
    add     r4, sp, #64
    stm     r4, {r5-r9, r11, r12}
    add     r12, r0, #92
    ldm     r12, {r4-r8}
    mov     r0, r10
    .balign 16
1:""")
emit(POLY_BLOCK)
print("""    subs    lr, lr, #1
    bne     1b
    ldr     r12, [sp, #96]
    add     r12, r12, #92
    stm     r12, {r4-r8}
    mov     r0, #0
    mov     r1, #0
    mov     r2, #0
    mov     r3, #0
    add     r12, sp, #64
    stm     r12!, {r0-r3}           @ erase r and s
    stm     r12, {r0-r2}
    add     sp, sp, #100
    pop     {r4-r11, pc}
    .size   aead_neon_poly, . - aead_neon_poly

@ void aead_neon_xor(u8 *dst r0, const u8 *src r1, u32 blocks16 r2), > 0
    .balign 16
    .global aead_neon_xor
    .type   aead_neon_xor, %function
aead_neon_xor:
    mov     r3, r0
1:  vld1.8  {d16-d17}, [r0]!
    vld1.8  {d18-d19}, [r1]!
    subs    r2, r2, #1
    veor    q8, q8, q9
    vst1.8  {d16-d17}, [r3]!
    bne     1b
    bx      lr
    .size   aead_neon_xor, . - aead_neon_xor

@ void aead_neon_zero(void *p r0, u32 blocks32 r1), p aligned to 16, > 0
    .balign 16
    .global aead_neon_zero
    .type   aead_neon_zero, %function
aead_neon_zero:
    vmov.i32 q8, #0
    vmov.i32 q9, #0
1:  vst1.64 {d16-d19}, [r0:128]!
    subs    r1, r1, #1
    bne     1b
    bx      lr
    .size   aead_neon_zero, . - aead_neon_zero

@ void aead_neon_words(u32 *dst r0, const u8 *src r1, u32 n r2), n > 0
    .balign 16
    .global aead_neon_words
    .type   aead_neon_words, %function
aead_neon_words:
1:  ldr     r3, [r1], #4
    subs    r2, r2, #1
    str     r3, [r0], #4
    bne     1b
    mov     r3, #0                  @ it may be from a key
    bx      lr
    .size   aead_neon_words, . - aead_neon_words

@ void aead_neon_prefetch(const void *p r0, u32 lines r1), > 0
    .balign 16
    .global aead_neon_prefetch
    .type   aead_neon_prefetch, %function
aead_neon_prefetch:
1:  pld     [r0]
    add     r0, r0, #32
    subs    r1, r1, #1
    bne     1b
    bx      lr
    .size   aead_neon_prefetch, . - aead_neon_prefetch

@ void aead_neon_wipe(void): clear the caller-saved NEON registers. The batch
@ function restores d8-d15, so no key material stays in those.
    .balign 16
    .global aead_neon_wipe
    .type   aead_neon_wipe, %function
aead_neon_wipe:""")
emit([f"vmov.i32 q{q}, #0" for q in [0, 1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15]] + ["bx lr"])
print("    .size   aead_neon_wipe, . - aead_neon_wipe")

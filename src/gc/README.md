# Authenticated half-gate kernels

This C11 library implements the two-party KRRW and WRK half-gate byte contracts of
emp-ag `2f7c1e903e1cc86149a89e20d3ac0e5df378d616`, with emp-tool
`a86af26cce26081565f66f76508a75358c6d54ba` and emp-ot
`5215f259f9fddac0f05f98b858ec056fa5d8d6e9`. These Apache-2.0 upstream
libraries supply the optional test oracle. The C implementation is independent;
it does not link emp, OpenSSL, or a C++ runtime.

The library is a kernel layer, not a complete maliciously secure protocol.
Callers supply checked authenticated preprocessing, fresh chunk seeds, and
role-separated materials. They also supply the network commitments, broadcast,
challenge generation, and MACCheck required by the enclosing protocol. Material
and the `(seed, gate index)` namespace must not be reused for another execution.
Tests and benchmarks intentionally reuse deterministic fixtures.

## Build and run

```sh
cmake -S . -B build-gc -DCMAKE_BUILD_TYPE=Release -DGC_NATIVE=ON
cmake --build build-gc
ctest --test-dir build-gc --output-on-failure -j1
taskset -c 2 build-gc/gc_bench
taskset -c 2 build-gc/gc_probes
```

CMake 3.20 suffices for the C targets. `GC_NATIVE` is off by default. It enables
`-O3 -march=native` in x86 architecture files only; the AES-NI file explicitly
excludes AVX-512 and VAES. Use the default for a distributable build: native
compilation can use other features of the build CPU. Runtime dispatch checks
AES/AVX2, VAES/AVX-512 with OS vector-state support, or Linux AArch64 AES HWCAP.
Explicit backend selection must pass `gc_backend_available`. Auto selection is
resolved when constructing a context; `gc_xor_layer` takes a resolved backend.
The NEON translation unit is compiled with `-march=armv8-a+crypto` on AArch64.

```sh
cmake -S . -B build-gc-san -DCMAKE_C_COMPILER=clang \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DGC_SANITIZE=ON
cmake --build build-gc-san
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build-gc-san --output-on-failure -j1
```

The optional oracle requires CMake 3.25, C++20 and OpenSSL 3.
GCC 11 is tested; Clang 14 cannot compile the pinned upstream structured-binding
lambda captures, so use a newer Clang for that optional C++ target. It is the only
configuration that fetches dependencies. Their three full commits are pinned.
Offline source trees can be supplied through the standard
`FETCHCONTENT_SOURCE_DIR_EMP-AG`, `FETCHCONTENT_SOURCE_DIR_EMP-TOOL`, and
`FETCHCONTENT_SOURCE_DIR_EMP-OT` CMake variables. The configuration verifies HEAD
against each pin. It never patches upstream headers. Set
`FETCHCONTENT_FULLY_DISCONNECTED=ON` together with all three source overrides
to ensure that configuration makes no network fetches.

```sh
cmake -S . -B build-gc-emp -DCMAKE_BUILD_TYPE=Release -DGC_EMP_TEST=ON
cmake --build build-gc-emp
ctest --test-dir build-gc-emp --output-on-failure -j1
```

## Encoding and formulas

Blocks contain little-endian bytes with the low 64-bit word first. Party 1 is
the evaluator; party 2 is the garbler. Delta_1's two low bits are `01`, and
Delta_2's are `11`. For a wire, `lambda = lambda_1 XOR lambda_2` and
`L = clear XOR lambda`. The active label is `A0 XOR L*Delta_2`; the label's low
bit is not the selector. Selectors are explicit canonical bytes 0 or 1.

Authenticated shares satisfy
`M_j[lambda_i] = K_j[lambda_i] XOR lambda_i*Delta_j`, where every K has low
bit 0. Sigma reconstructs `lambda_a AND lambda_b`. An output mask is independent
preprocessed material. Define `Q(w)=K_2[lambda_w,1] XOR lambda_w,2*Delta_2`.
The garbler's material arrays are `a=Q(a), b=Q(b), c=Q(sigma) XOR Q(out)`.

For gate g, use `Ha=H_(2g)` and `Hb=H_(2g+1)`:

```text
G0 = Ha(A0) XOR Ha(A0 XOR Delta_2) XOR Q(b)
G1 = Hb(B0) XOR Hb(B0 XOR Delta_2) XOR A0 XOR Q(a)
C0 = Ha(A0) XOR Hb(B0) XOR Q(sigma) XOR Q(out)
designated = bit1(C0)
```

The evaluator's arrays are `a=M_2[lambda_b,1]`, `b=M_2[lambda_a,1]`, and
`c=M_2[lambda_sigma,1] XOR M_2[lambda_out,1]`. They are P1's own MACs under
P2's key. Evaluation is:

```text
C = Ha(A) XOR Hb(B) XOR material.c
    XOR La*(material.a XOR G0)
    XOR Lb*(material.b XOR G1 XOR A)
Lg = designated XOR bit1(C)
```

An honest result satisfies `C=C0 XOR Lg*Delta_2`. Decode using
`clear_out=Lg XOR lambda_out`. `gc_rows` stores two 128-bit rows and one byte
for the designated bit, in separate arrays. This is the exact logical row
content; it does not implement upstream's packed-bit network serialization.

The pinned hash is **MITCCRH<3>**, not one globally fixed-key AES hash. Let
`S=seed XOR makeBlock(0,2)`, with `makeBlock(high,low)` in upstream notation.
Lane gid i uses public AES key `S XOR makeBlock(i>>3,0)`:

```text
H_i(X) = AES_key(c_(i mod 8)(X)) XOR c_(i mod 8)(X)
```

The eight linear maps act on low-to-high 32-bit words. Each entry below is the
bit mask of input words to XOR for one output word:

```text
{4,8,5,10}    {5,10,1,2}   {3,5,12,1}   {2,7,8,9}
{7,13,9,11}   {13,3,11,12} {8,9,10,14}   {9,11,14,6}
```

`gc_ctx_init` expands public AES keys once, one per four gates; the resulting
schedule occupies 44 bytes/AND. This is public setup, separate from cryptographic
preprocessing. `first` identifies the first AND's index and may be unaligned.
All batches must lie in the prepared range. Contexts are immutable after setup
and can be read concurrently with disjoint caller-owned output arrays.

Free XOR XORs zero labels, active labels, opened masks, and share bundles.
NOT XORs the garbler zero label with Delta_2 and the evaluator's opened mask
with 1, leaving its active label and the mask shares unchanged. For public v,
mask shares are zero, the zero label is v*Delta_2, and the active label is zero
with opened mask v.

## WRK evaluator-local authentication

For gate g, let `Ha=H_(4g)`, `Hb=H_(4g+1)`,
`Fa=H_(4g+2)`, and `Fb=H_(4g+3)`, using the same sender-2 seed,
MITCCRH maps and key derivation above. WRK consumes four gids per AND,
so its self rows and output labels differ from KRRW after the first gate.
The default window selects coordinate 0 plus coordinates 3 through rho+2,
for rho=1..125. Let w=rho+1 be its size and `[X]w` retain exactly those
selected coordinates (not a shift to contiguous low bits).
The half-gate rows and zero label are:

```text
G0 = Ha(A0) XOR Ha(A0 XOR Delta_2) XOR Q(b)
G1 = Hb(B0) XOR Hb(B0 XOR Delta_2) XOR A0 XOR Q(a)
C0 = Ha(A0) XOR Hb(B0) XOR Q(sigma) XOR Q(out)
T0 = [Fa(A0) XOR Fa(A0 XOR Delta_2) XOR M_1[lambda_b,2]]w
T1 = [Fb(B0) XOR Fb(B0 XOR Delta_2) XOR M_1[lambda_a,2]]w
T2 = [Fa(A0) XOR Fb(B0) XOR M_1[lambda_sigma,2]
      XOR M_1[lambda_out,2]]w
```

P2 holds the zero labels, Delta_2, its Q coefficients, and its own MACs
under P1's key used in T. P1 holds active labels A/B, opened input masks
La/Lb, its own MAC coefficients under P2's key for label evaluation,
and its keys `k0=K_1[lambda_b,2]`, `k1=K_1[lambda_a,2]`,
`k2=K_1[lambda_sigma,2] XOR K_1[lambda_out,2]`.
P1 also holds Delta_1 and its own bits
`r=lambda_b,1 | (lambda_a,1 << 1) |
((lambda_sigma,1 XOR lambda_out,1) << 2)`.
Neither evaluator API nor public WRK context needs Delta_2 or zero labels.
The garbler never needs Delta_1 or P1's keys. P2 sends G0/G1 and T0/T1/T2;
WRK sends no designated bit. P1 computes:

```text
C = Ha(A) XOR Hb(B) XOR material.c
    XOR La*(material.a XOR G0)
    XOR Lb*(material.b XOR G1 XOR A)
v = [Fa(A) XOR Fb(B) XOR T2 XOR La*T0 XOR Lb*T1
     XOR k2 XOR La*k0 XOR Lb*k1]w
u = bit0(v)
abort unless v == [u*Delta_1]w
own = (La*(r & 1)) XOR (Lb*((r >> 1) & 1)) XOR ((r >> 2) & 1)
Lg = (La AND Lb) XOR own XOR u
```

Authenticated preprocessing makes v equal to Delta_1 times P2's share of
`Lg XOR (La AND Lb)`. Coordinate 0 of Delta_1 is 1; the default window
excludes public coordinates 1 and 2 and includes rho secret coordinates.
This gives soundness at most `2^-rho` per forgery attempt under the enclosing
protocol's assumptions, for either prep orientation. Abort the run on
the first mismatch; restarting evaluation with modified rows must not provide
another attempt with the same material. No garbler message follows evaluation
for P1's per-gate mask authentication. Upstream separately checks delivered
output masks at the garbler, against its output labels.

The check authenticates the opened mask recovered from selected T rows. Every
single-bit flip within a selected T window fails unless it equals the entire
windowed Delta_1 (the bit-0 flip is the exceptional possibility). T0 is unused
when La=0; T1 is unused when Lb=0; unselected coordinates are not transmitted.
**G0/G1 do not enter this gate's authentication equation.** A selected G-row
bit flip can corrupt C while this gate's check passes. Corruption of a label
used by a later AND is checked there through its hash pads. Thus bit compatibility
with pinned WRK does not provide immediate detection of every G-row mutation.
Tests explicitly preserve this distinction.

Logical storage uses full blocks with zeroed T padding. Packed transport costs
`32*n + ceil(3*n*w/8)` bytes for a window of n ANDs, versus
`32*n + ceil(n/8)` in KRRW. At rho=40 the amortized costs are 47.375
and 32.125 bytes/AND, respectively. These counts exclude preprocessing, seeds,
framing and output delivery. The kernels do not serialize network frames.

At rho=64 the WRK payload is 56.375 bytes/AND. The prep row codec packs
its three 65-bit T rows in selected-coordinate order; it already uses this
window and needs no encoding change.

`gc_wrk_ctx_init` accepts rho in 1..125 and prepares public schedules at
88 bytes/AND (one key per two gates). Its context contains no authentication
secret. `gc_wrk_default_window` returns that default mask, or zero for an
unsupported rho. `gc_wrk_ctx_set_window` selects an explicit window after
initialization. Declare every known public key coordinate in its public-bit
mask: both masks must include bit 0, and at least rho selected coordinates
must be nonpublic. An invalid selection leaves the context unchanged.
The native emp differential oracle explicitly selects its historical low
rho+2 coordinates with public bits 0 and 1. That format supports rho=126
through the setter (initialize a default context at rho=125 first). Mapped
prep keys have three public coordinates and support at most rho=125.

`gc_wrk_garble` takes Delta_2 and P2's MAC material separately;
`gc_wrk_evaluate` takes Delta_1 and P1's private keys/bits. The authentication
relations above apply with either native or mapped keys. The evaluator's
Delta has bit 0 set, its authentication keys have bit 0 clear, and its
selected nonpublic key coordinates must supply the requested entropy.
Coordinates 1 and 2 need no native pin values in this check. Material arrays
and rows have n elements,
`first+n <= ctx->gates`, and selectors are canonical 0/1 bytes. A successful
batch returns `SIZE_MAX`; failure returns the absolute AND index `first+i`
and leaves outputs from i onward untouched. Discard the run after failure.
The WRK Keccak entry points preserve that gate index through the static walk
and mark the whole state invalid on failure. All four tiers run the same row
and check algebra with their own AES implementation, including short batches.
The existing KRRW entry points and structures retain their original contract.

## Circuits and Keccak

`gc_bristol_read` accepts Bristol Fashion input/output group headers and
XOR/AND/INV/EQW gates. It rejects unsupported operations, multiple drivers, forward
references, out-of-range wires, undefined outputs and trailing tokens. The
internal form additionally supports public ZERO and ONE. Gates must initially
be topologically ordered, with fresh output wires. Scheduling stably groups
linear gates at AND depth d, followed by independent AND gates at depth d+1.
Material and row arrays follow this scheduled AND order. The final `outputs`
wires are the circuit outputs. A caller initializes the first `inputs` labels
and evaluator masks before invoking the interpreter.

The dedicated Keccak-f[1600] walk uses 24 chi batches of 1600*instances ANDs,
with round-major material. Label bits are lane-contiguous: wire index
`instance*1600 + (x+5*y)*64 + z`. Theta uses contiguous XOR kernels; rho/pi use
lane rotations/copies; chi hashes one batch; iota uses NOT/constant handling.
The caller supplies 1600*instances state labels and, for evaluation, opened
masks in that layout. The whole-circuit routines allocate temporary workspace
per invocation. There is no preprocessing hidden inside either execution path.

## Checks and limitations

For mask w, the local SPDZ share is
`S_i(w)=lambda_w,i*Delta_i XOR M_peer[lambda_w,i] XOR K_i[lambda_w,peer]`.
`gc_witness` assembles the gate-local KRRW block:

```text
mu_i = ((La AND Lb) XOR Lg)*Delta_i XOR La*S_i(b)
       XOR Lb*S_i(a) XOR S_i(sigma) XOR S_i(out)
```

The two honest blocks agree. A wrong output mask changes their XOR by
Delta_1 XOR Delta_2. Upstream folds these blocks with a challenge sampled after
the opened-mask broadcast, then performs a committed symmetric equality check.
The C kernel exports local witness assembly, not that network protocol.

Not every row change affects the decoded output or this witness. An unused row
or a final-label high-bit change can leave KRRW's mask check unchanged. Tests
exercise mask-changing row corruption and compare local witnesses. Their
additional `gc_label_check` is a **trusted two-role test oracle** which knows
the zero label and Delta; it is not an evaluator-only authentication mechanism.
Upstream output-label keys use a separately domain-separated random oracle;
that protocol is not implemented here.

The portable AES reference uses a byte S-box lookup table and is not hardened
against cache timing. Hardware backends use AES instructions, including x86
tails and short batches. The NEON source has been cross-compiled, but execution
and measurements require ARM hardware. Neither timing-leakage tests nor a
complete protocol security audit are provided.

Fixtures in `tests/gc/fixture.h` generate deterministic, insecure masks and
MACs with the exact algebraic relations above. The interpreter and Keccak tests
propagate complete authenticated bundles through free gates and generate sigma
from the actual input masks at each AND. They are not authenticated-triple
preprocessing protocols.

Benchmarks report medians of 11 samples after warm-up, a single thread, and
serialized TSC ticks where available. TSC ticks are reference cycles, not
frequency-adjusted core cycles. Public key setup, fixture generation and
network authentication are excluded from kernel columns. Public setup has its
own median column. Whole Keccak columns include allocation, state copying,
linear layers, mask propagation, gather/scatter and all chi kernels.

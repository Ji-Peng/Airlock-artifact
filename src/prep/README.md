# Two-party preprocessing

Enable `GC_PREP` to build the C API in `prep.h`. The implementation uses
C++20 and the same pinned emp-ag, emp-ot and emp-tool dependencies as the
optional differential oracle. Default builds do not fetch or compile them.
`FETCHCONTENT_SOURCE_DIR_EMP-AG`, `FETCHCONTENT_SOURCE_DIR_EMP-OT` and
`FETCHCONTENT_SOURCE_DIR_EMP-TOOL` can select existing pinned checkouts.

```
cmake -S . -B build -DGC_PREP=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
ctest --test-dir build --output-on-failure -j1
```

Each process calls `prep_create` with party 0 or 1 and the same public counts.
The adapter uses emp NetIOMP/NetIO TCP, with two directed connections on
base port plus 1 and 2. It does not use the src/net transport for preprocessing.
The session uses malicious SilentFerret B13 COT and BMM base OT. The default
PREP_BANK mode uses declared cut-and-choose banks. Its byte-oriented planner
chooses bank widths under a default 2097152-output cap, including useful
padding at statistical thresholds. The `batch` option overrides that cap
(up to 4194304); it is not a fixed bank size. `prep_bank_plan` queries the
selection and exact predicted bank-protocol traffic without a connection. PREP_LEAKY uses upstream function-dependent leaky ANDs on
the actual input masks. It returns the same bidirectional products and kernel
views, and keeps the share generator alive until all product calls finish.
At least two pool workers are required for network progress. The thread pool
size is configurable; Ferret uses its upstream two-worker default.

`prep_masks` and, in BANK mode, `prep_triples` contain this process's local BDOZ view:
bit, MAC under the other party's Delta, and key on the other party's bit.
`prep_delta` returns only this process's secret Delta. Never transmit it or
another process's complete view. Every bit, including all three members of a
triple, is authenticated in both directions from the same generation.

Native party 2 becomes party 0, and native party 1 becomes party 1. For
key owner i, a public binary linear map acts on its Delta and keys and on
the peer's corresponding MACs. T0 sets bit 1 to bit 0 and clears bit 2;
T1 clears bit 1 and sets bit 2 to bit 0. Native Deltas have bit 0 set, so
the mapped Deltas always end in 011 and 101, respectively, even if a
corrupted sender clears its native designated coordinate. Honest native
Delta images are unchanged. Each mapped honest Delta has 125 secret
coordinates. Linearity preserves
`T_i(M) = T_i(K) XOR x T_i(Delta_i)` for every key, Delta and share bit x.
The maps preserve bit authentication, XOR and triple relations.

No upstream file is changed. Each share retains native coordinates 1 and 2
of both MAC and key in four opaque auxiliary bits. Preserve this metadata
through `prep_xor` and `prep_public`. Public constants are formed in the
native representation and mapped with the same maps; in particular,
T0(e0)=011. The mapped view is a local deterministic projection of native
state. BANK's native triple checks finish before export. LEAKY exports
mapped masks before its later product checks, lifts inputs exactly back to
native tags for those checks, then maps the resulting products. Its leaky
windows therefore retain all native secret coordinates. The session retains
its native Delta internally until destruction, and LEAKY also retains its
native share generator; the 125-bit statement describes the mapped key.

All product calls and native preprocessing checks must finish before any
long-term application inputs are committed or otherwise bound to the run.
This rule applies to both modes, including products for both circuit
orientations. Combine authenticated tags through `prep_xor` and
`prep_public`. Any application GF(2^128) arithmetic on tags, including
witness folding or batch checks, uses mapped values only. The maps do not
commute with field multiplication: multiplying native tags and then mapping
is not a valid substitute. The adapter alone lifts to native tags for the
native engine's checks; do not pass mapped tags into native engine code.

Use `prep_xor` to propagate masks through XOR gates. NOT/EQW propagate the
same mask; constant wires have the zero mask. Assign fresh generated masks
to inputs and AND outputs. Call `prep_multiply` on a batch of actual AND
input masks to obtain authenticated products. In BANK mode it
consumes fresh triples in order and checks two masked openings. In LEAKY
mode it runs the function-dependent protocol, whose first b row is the actual
second input mask, then checks its single Beaver opening after the leaky
check. Calls must occur in identical public order at both parties. Exhaustion
is rejected. Exported triples are for inspection or an alternative consumer; they must never also be used outside the session
while the session consumes them.

For LEAKY, zero-initialize prep_options, set mode=PREP_LEAKY, and supply
product_widths and product_calls. The nonzero widths must sum to the legacy
`triples` count, which is the product budget in this mode. Each width is at
most 1048576. Both parties agree the exact plan before COT setup; multiplication
rejects a width different from the next declared call. `prep_triples` returns
NULL in this mode because it does not produce independent random triples.

Only mask counts and product-call widths are needed before Delta generation;
the actual public circuit wiring can be used afterward to assemble the masks.
Masks depend on fresh AND-output masks, not on their products. Consequently
all mask pairs can be assembled across circuit layers before one large product
call (or declared chunks), improving the bucket bound and reducing flights.

Call `prep_pack` for each garbler direction with the authenticated input
masks, their product, and the output mask. It fills six block arrays and a
packed-bit array in the exact gc kernel layouts. When this process garbles,
`primary` supplies Q(a), Q(b), Q(product XOR output), and `check` supplies
its MACs on (b,a,product XOR output). When it evaluates, `primary` supplies
its MACs in that latter order, `check` its keys, and `packed` its three bits.
The Q/M difference is the full shared mask times the garbler's Delta.
Independent circuits need triples for the sum of their mask products; a
product already computed for one graph supports either orientation of that
same graph. Never reuse a random triple for a different multiplication.

Initialize KRRW with `gc_ctx_init_mask_bit`, selecting garbler+1. Its default
initializer retains bit 1 behavior. For WRK initialize with rho=64. Its
default window equals `prep_wrk_window()`: bit 0 plus bits 3..66, with
exactly 64 unpinned evaluator-key coordinates. In general the constructor
selects bit 0 plus the rho lowest coordinates above bit 2, for rho=1..125.
`gc_wrk_ctx_set_window` supports explicit alternatives and validates the
number of secret coordinates against the caller's public-coordinate mask;
for these mapped keys that mask must include bits 0, 1 and 2. The prep row
codec uses the fixed rho=64 default window. Derive public seeds with
`prep_hash_seed` and unique circuit ids per direction, and sample input zero
labels with a CSPRNG.
The caller implements the application input/output protocol and final KRRW
MAC check. `prep_open` is a public authenticated opening, not a private input
protocol. KRRW's witness function alone is not a network MAC check.

The whole preprocessing target is 2^-64. BANK allocates at most 2^-65 to
its combined correctness/leakage error and divides it over the declared bank
count. This leaves half the session budget for authentication/check events;
it replaces the earlier conservative internal ssp=66 allocation. Its batch
bound is correctness plus leakage, not either term individually. Authentication
has 125 secret bits after mapping, with 128-bit ordered-vector opening tags.
The API limits generation counts to 2^27 and prep_open's bit count to 2^32;
these limits leave slack between the 2^-65 bank bound and the 2^-64 target.
LEAKY uses internal ssp=66+ceil(log2(product_calls)). Each call has leakage
bound 2^-B * width^(1-B), and leaky correctness error at most 2^-ssp.
Summing both terms over all declared calls gives at most 2^-65, leaving room
for authentication events below the whole-preprocessing 2^-64 target.
The statistics expose the selected internal ssp, completed call count,
maximum bucket size and the sum of the planned LEAKY bounds. BANK retains
its previous per-bank bound fields.
These statements inherit emp's computational OT, hash, LPN and transcript
assumptions. They do not claim a 2^-64 union bound for an unlimited number of
online WRK checks. WRK checks mask recovery per gate; corruption solely in
the two label rows can require a subsequent gate or final output check.

Protocol authentication/transport failures terminate the process through emp.
Abort the entire session on any failure. Do not retry changed rows or reveal
outputs after a failed check. Counts/allocations have ordinary C API errors;
callers must coordinate termination if either side cannot continue.

The tests run two loopback processes under a foreground supervisor. They open
all masks solely to validate the fixture outputs. This test protocol is not
an application input/output protocol. Production preprocessing has no fault
hooks. A separate test library enables upstream hooks to corrupt candidate
triples before the cut, and the low/high leaky receiver windows before F_eq.
Tests also corrupt each retained auxiliary coordinate, a MAC and a WRK T2
row in both directions. A local test uses the production maps with forged
native designated bits and verifies both garbling orientations.

The foreground benchmark selects the mode with `--prep bank` or
`--prep leaky`. At n=1048576 it builds a public seeded random graph with
32 layers of 32768 ANDs. Each AND input XORs two previous-layer wires.
It draws one input-layer mask per wire and one fresh mask per AND output,
assembles all input-mask pairs, then multiplies them in one flat call and
packs both direction layouts. Counts include setup and all checks; RAW is
the constructor prefix, while STATS includes the products and layouts.
At n=4194304 the graph has 128 layers. BANK still accepts the full product
call; LEAKY declares four calls of 1048576 products to bound its scratch.
These RAW prefixes cover different work in BANK and LEAKY, so compare STATS.
Sum the two sent counters once for total bidirectional communication.
PHASE records are disjoint: control, setup, mask_cots, candidate_cots,
triple_protocol, products and openings. Their byte totals must equal STATS.
BANK also checks measured triple_protocol bytes against the network-free plan.
Setup is the native COT constructor, including BMM/bootstrap and every prepaid
SilentFerret round. Consequently mask/candidate draw byte counters can be zero;
that is not a claim that those COTs have no communication cost. Control contains
the mesh handshakes and the session/plan agreement. Phase times exclude some
local assembly/allocation work; the total timer includes it.

```
python3 tests/prep/run.py --exe build/prep_integration --mode bench \
  --prep bank --n 1048576 --workers 4 --output build/prep-bank.json
python3 tests/prep/run.py --exe build/prep_integration --mode bench \
  --prep leaky --n 1048576 --workers 4 --output build/prep-leaky.json
```

`prep_open` bit-packs its share bits and rejects nonzero unused high padding.
BANK's two masked differences now cost 2*ceil(2*n/8) bytes across the parties,
plus two 16-byte MAC tags, instead of 4*n bytes plus those tags. The ordered
MAC-vector checks are unchanged. The plan binds the opening encoding version,
so an older byte-opening peer aborts before COT setup.

The byte model uses four rounded population bit vectors (candidate corrections
and masked products across the two parties), two rounded cut/sacrifice/combine
opening vectors, and 192 bytes for the bank coin/tags. The planner compares
balanced bank counts, tests feasible statistical transition widths, and prunes
later counts with a relaxed prime bound. Its objective excludes COT setup and
product openings, which are reported separately. It retains the upstream
parameter function and protocol, without changing any upstream source.

`prep_wrk_payload_size/encode/decode` implement compact WRK row transport for
prep_wrk_window: two full label blocks plus three 65-bit authentication rows,
32*n+ceil(195*n/8) bytes. Integration tests send this encoding and reject
noncanonical padding. The benchmark separately packs and round-trips 4096
real generated rows, measuring 230912 bytes, or 56.375 B/AND. This row work
is outside preprocessing timing. KRRW's two label rows cost 32 B/AND; its
additional designated bit costs another 0.125 B/AND when packed.

Workers are progress threads as well as compute workers. To measure a serial
compute budget, pass `--workers 2 --cores CORE_A CORE_B` to bind each process
to one distinct physical core. This is one core per party, not a claim that
emp supports a literal single-thread process. Timing includes connection
setup in the benchmark; network counters include application payloads and mesh
handshakes, and exclude TCP/IP framing. These measurements exclude garbling
and the application's input/output protocol.

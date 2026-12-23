# Dealer-free keys and authenticated instances

Enable `GC_PREP` to build `tdec_real`. It links the C preprocessing,
arithmetic, conversion, lattice and garbling interfaces; C++ is confined to
the existing emp adapters. Offline emp source overrides and
`FETCHCONTENT_FULLY_DISCONNECTED=ON` work as described in `src/prep/README.md`.

`tdec_real_keygen` runs one dealer-free generation attempt. Both endpoints
supply the same parameter set, instance identifier and circuit directory,
and their physical party indices. Supply a `tdec_keygen_guard_t` with a
nonzero attempt limit and a logging callback. The caller must keep this
budget and log outside its rollback domain. The callback records an attempt
before networking and records success or failure afterwards. An exhausted
budget or failed log rejects the call. The protocol never retries internally.
Every new attempt generates fresh correlation keys and system randomness.

Key generation uses a commit/reveal coin flip for the public matrix seed,
joint authenticated random CBD bits, masks proven in Boolean and arithmetic
form, a per-gate checked circuit for masked secret/error coefficients and
the commitment to the rejection secret, and an authenticated opening of
the public-key polynomial vector. The evaluator proves its output labels
and opens its output-mask shares before the garbler opens its shares.
Only public masked coefficients, the public key and the commitment leave
their authenticated computations. Success returns a local long-term share
with `auth=0`. `tdec_real_offline` must bind it before online decapsulation.

## Requester types

`tdec_online_circuits_load_typed` selects external, server 0 or server 1
requesters. All slots in one instance use the loaded type. The ordinary
loader selects external requesters. Server slots use `beta_tail_server`,
which returns only the 256-bit key and has no tag-key inputs.

The existing slot structures identify circuit roles: `tdec_slot_p0_t`
garbles alpha and evaluates beta; `tdec_slot_p1_t` evaluates alpha and garbles
beta. For a server 1 requester, physical server 1 owns the former structure
and physical server 0 owns the latter. Initialize each execution context
with this circuit-role index. Keep `options.party` and `key.party` equal
to the physical identity. Correlation keys retain their physical pin maps,
and binding and bound-input ownership retain their physical identities.
The selected slot type also enters the query agreement hash.

After successful `tdec_online_p0_exec`, the beta evaluator uses
`tdec_server_finish` to reconstruct its key from the release packet sent
with the last flight. The packet encrypts the peer's output-mask shares
and the hash of their MACs under the evaluator's global Boolean key.
The evaluator recomputes the expected MACs and compares their hash before
returning any key. For a server 1 requester the same operations use the
swapped circuit roles. A failed cryptographic check discards the instance.

The test driver uses ephemeral one-shot processes and in-memory slot
consumption. Deployment still requires the enclosing durable slot counter,
authenticated private channels, and instance-wide cancellation on failure.

## Verification

Generate circuit files with:

```
python3 -m tools.circuits online --paramset 512 --export-dir build/online_circuits
python3 -m tools.circuits online --paramset 768 --export-dir build/online_circuits
```

Build the driver and run tests serially:

```
cmake --build build --target tdec_real_app -j4
ctest --test-dir build -R '^(keygen_circuit|real_keygen_512|real_keygen_768|real_server_requester_512|real_server_requester_768|online_real|online_real_768)$' --output-on-failure -j1
```

The KeyGen cases compare generated-key encapsulation and two-party
decapsulation with mlkem-native on valid and invalid ciphertexts. They also
reject a changed check row, a wrong arithmetic share opening, and a wrong
commitment output. Server requester cases cover both ciphertext classes and
an altered encrypted release mask for each role. Native reference-key
reconstruction occurs only in the test driver, after the isolated protocol
processes have finished.

The circuit test evaluates 200 sampled keys in parallel and reports CBD
histograms and chi-square statistics. To check 200 complete network key
generations and reconstruct both the secret and error coefficients in the
test driver instead, run:

```
build/tdec_real --test --distribution 200 --paramset 512 --circuit-dir build/online_circuits
```

KeyGen byte counters sum both endpoints' application sends once. Timings
include fresh cryptographic preprocessing and protocol execution, excluding
circuit file loading and application log persistence. The circuit counts are 59,584 ANDs at 512 and 69,312
at 768. The server beta suffixes use 19,455 and 25,855 ANDs, respectively.

## Proof-carrying rejection (mode A)

Mode E is the default and keeps the garbled rejection computation. Mode A
lets physical P1 hold the complete rejection secret z and randomness omega.
This intentionally exposes the implicit-rejection key to a corrupted P1.
The lattice secret remains additively shared. P0 stores zero z and omega.

Select A with `tdec_online_circuits_load_mode` and import with
`tdec_dealer_split_key_mode` or `tdec_real_key_load_mode`. For dealer-free
KeyGen, set `options.mode = TDEC_MODE_A`. Persisted key shares encode their
mode and the loader rejects a mismatched requested mode. The binding
circuit still checks `C_z = SHA3-256(z || omega)` using zero P0 inputs.
Only P1 commits z and omega. The ZK proof uses this same committed z.

There are no garbled beta_J masks, products, or tables in A. Its Bristol
circuit instead supplies the compiled ZK statement, with public ciphertext,
zero z_0, and committed z_1. Each slot receives disjoint authenticated ZK
bits and independent Kbar input masks for beta_tail. P0 opens its Kbar
mask shares to P1 offline with MAC checking.

F1 carries ZK corrections, the authenticated opening of Kbar XOR P1's
input-mask shares, and active Kbar labels. P0 chooses a fresh 16-byte seed
after receiving F1 and sends it in F2. The verifier pass overlaps the
prover's response. F3 carries the 32-byte ZK response instead of the J
answer. P0 checks the proof and Kbar opening before evaluating beta_tail;
its per-gate checks validate the labels against the derived masked bits.
P0 releases no output or release key until all checks pass. Failures
consume the slot and invalidate the instance through the existing store
and caller cancellation rules.

Mode A supports external, server-0, and server-1 requesters. In server-1
requester slots, the garbling roles of alpha and beta swap while physical
P1 remains the rejection prover and physical P0 remains the verifier: P1
consumes its proof masks durably and sends its commitment and Kbar opening
with the request; P0 checks the opening under a fresh OS seed and sends the
active Kbar labels for beta_tail together with the seed in Flight 1; P1
sends its proof response in Flight 2; and P0 sends Flight 3 and the release
packet only if the proof check passes.
Dealer slot generation supports E only; A requires real preprocessing.

```
build/tdec_real --test --mode A --paramset 512 --circuit-dir build/online_circuits
build/tdec_real --test --mode A --keygen --quick --paramset 512 --circuit-dir build/online_circuits
build/tdec_real --bench --mode A --paramset 768 --slots 4 --rtt 35 --circuit-dir build/online_circuits
ctest --test-dir build -R real_mode_a_512 --output-on-failure
```

Benchmark JSON records the mode, per-phase offline traffic, and per-slot
online bytes and latency. Offline bytes per slot are the sum of both
parties' total sent bytes divided by the number of slots, including
instance setup and binding. RTT injection delays only the server channel.

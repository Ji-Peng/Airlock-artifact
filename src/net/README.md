# Two-party network transport (`tdec_net`)

This C11 static library (`tdec_net`) provides a blocking two-party TCP
transport, an in-process bidirectional loopback pipe pair, per-round and
labelled per-flight byte accounting, a lockstep flight multiplexer, and a
user-space receive-side WAN link emulator.

## Build and test

```sh
cmake -S . -B build-net -DCMAKE_BUILD_TYPE=Release
cmake --build build-net --target tdec_net tdec_test_net
ctest --test-dir build-net -R '^tdec_net$' --output-on-failure -V
```

## API overview

Header: `src/net/net.h`.

### Connection lifecycle

- `tdec_net_tcp_listen(bind_host, port, &listen_fd, &bound_port)` binds a
  TCP listening socket (`port == 0` selects an ephemeral port).
- `tdec_net_tcp_accept(&net, listen_fd, party_id)` accepts one peer on an
  open listening descriptor.
- `tdec_net_tcp_server(&net, bind_host, port, party_id)` listens, accepts
  one peer, and closes the listening socket.
- `tdec_net_tcp_connect(&net, host, port, party_id, timeout_ms)` connects
  with retry on `ECONNREFUSED` until `timeout_ms` elapses (`0` uses
  `TDEC_NET_DEFAULT_CONNECT_TIMEOUT_MS`, 10 s).
- `tdec_net_loopback_pair(&p0, &p1)` creates an in-process bidirectional
  pipe pair (`p0.party_id = 0`, `p1.party_id = 1`).
- `tdec_net_set_recv_timeout(&net, timeout_ms)` sets the per-receive
  deadline (`0` restores `TDEC_NET_DEFAULT_RECV_TIMEOUT_MS`, 30 s).
- `tdec_net_close(&net)` closes file descriptors (idempotent).

### Data transfer and multiplexing

- `tdec_net_send` / `tdec_net_recv`: exact-length blocking send and
  receive.
- `tdec_net_send_frame` / `tdec_net_recv_frame`: 4-byte little-endian
  length-prefixed frames up to `TDEC_NET_MAX_FRAME_BYTES` (64 MiB).
- `tdec_net_exchange(&net, send_buf, send_len, recv_buf, recv_len)`:
  simultaneous bidirectional transfer using `poll()`, followed by
  `tdec_net_end_round()`.
- `tdec_net_mux_run(&net, tasks, n_tasks)` and `tdec_net_mux_now_ns(&net)`:
  cooperative lockstep flight multiplexer (up to 8 lanes) that coalesces
  per-lane flights into one transport exchange per round.

### Byte, round, and named flight accounting

Every send/receive updates lifetime payload and wire counters on
`tdec_net_t` (`total_bytes_sent`, `total_bytes_recv`,
`total_payload_bytes_*`, `total_wire_bytes_*`), round-trip counters
(`sync_rtts`, `exchanges`, `recv_after_send`, `send_calls`, `recv_calls`),
and the active round and flight counters:

- `tdec_net_end_round(&net, &stats)` commits the current round into
  `net.rounds[0 .. net.rounds_recorded - 1]` (up to `TDEC_NET_MAX_ROUNDS`),
  increments `net.round_count`, and clears the current-round accumulators.
- `tdec_net_flight_begin(&net, label)` opens a labelled flight entry in
  `net.flights[0 .. net.flights_recorded - 1]` (up to
  `TDEC_NET_MAX_FLIGHTS`, label up to `TDEC_NET_FLIGHT_LABEL_MAX - 1`
  bytes) and tags subsequent rounds with `label` while active.
- `tdec_net_flight_end(&net, &stats)` closes the active flight and
  optionally copies its counters.
- `tdec_net_reset_stats(&net)` zeroes all byte, round, and flight counters.

## Receive-side WAN link emulator

Each directed link is configured via `tdec_net_link_t` (`delay_ns`,
`bandwidth_bps`, `jitter_ns`, `seed`), `tdec_net_set_rx_link`,
`tdec_net_set_profile`, `tdec_net_set_profile_name`, or the
`TDEC_NET_PROFILE` environment variable (`none`, `lan`, `wan50`, `mobile`):

| Profile | One-way delay | P0 -> P1 bandwidth | P1 -> P0 bandwidth |
|---|---|---|---|
| `none` / `lan` | 0 ms | unlimited | unlimited |
| `wan50` | 25 ms | 400 Mbit/s | 400 Mbit/s |
| `mobile` | 50 ms | 50 Mbit/s | 200 Mbit/s |

### Delivery model

A frame of `B` wire bytes (4-byte length header plus payload for framed
calls, or raw byte count for unframed calls) handed to the link at
monotonic time `t_send` is delivered no earlier than:

```text
start      = max(t_send, busy_until)
busy_until = start + ceil(B * 8 * 10^9 / bandwidth_bps)
ready      = max(busy_until + max(0, delay_ns + J), last_ready)
```

where `J ~ N(0, jitter_ns^2)` is sampled from a seeded SplitMix64 PRNG via
Box-Muller, and the final `max(..., last_ready)` preserves per-link FIFO
order. Setting `bandwidth_bps == 0` disables serialisation delay; setting
`jitter_ns == 0` sets `J = 0`.

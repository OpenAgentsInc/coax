# 24. A complete boundary

The Mandelbrot project in Chapter 2 introduced the language. This project
connects the pieces you need in an application: an existing protocol,
generated codecs, checked request decisions, a native effect, retained
storage, failures and independent verification.

It is a local command-line program, not a new app screen or cloud service.
It writes a real protobuf file, closes it, reads it back and delivers a
completion. We control the order of callback delivery so the stale-result
case is repeatable, without depending on thread timing.

The full source lives in
[examples/ch24_workflow](https://github.com/OpenAgentsInc/openagents/tree/main/books/coax/examples/ch24_workflow).
It reuses Chapter 15's request machine.

## Choose an existing contract

The repository's `ios-home` descriptor profile includes the published
`openagents.engine.v1.HudInvocation` message. Its fields are:

```protobuf
message HudInvocation {
  uint32 schema = 1;
  string world = 2;
  string action_id = 3;
  string request_id = 4;
  uint64 revision = 5;
}
```

We do not change that schema. The book uses `world = "book"` and
`action_id = "preview"` as a local convention. These names do not register
an action in the OpenAgents Metaverse. A decoded invocation is data, not permission to
invoke a screen or run code.

For the exercise, `revision` carries the request epoch. This is a local
test convention, not a new definition of revision for every HUD consumer.
A production surface must follow its actual invocation and admission
contract.

## Generate the representation adapter

`workflow.coax` imports the checked-in descriptor relative to its own
location and loads `../lib/ch15_request_policy.coax`. `run.sh` compiles
that real source graph directly. The example builds with the compiler, host C
compiler and shell; neither Python nor `protoc` is a build dependency.

The Coax adapter has two exported procedures:

| Procedure | Result and ownership |
| --- | --- |
| `workflow_packet(epoch, out)` | Writes into caller-owned output; returns its byte count, or `-1` for a codec failure |
| `workflow_read(wire)` | Borrows the input during the call; returns a copied `u64` revision and an error code |

The writer alternates two 128-byte scratch buffers while applying
setters, then encodes into the caller's output. It returns no view into
its local arrays. The reader copies a scalar, so no borrowed packet view
escapes it either. Its full-width `u64` result is deliberate: a wire
revision must not silently narrow to the request machine's `u32` epoch.

The representation adapter does not apply a domain authorization policy.
The request decisions live in their own `#authority` source unit, loaded
into the same program. Source-unit authority in 0.11.0 keeps the policy
checked without marking every generated accessor in the unmarked adapter.
Both sets of exports share one generated C library and header. Importing
the descriptor inside the authority unit would still make its generated
declarations subject to that unit's obligations.

## Write the checks at the right boundary

The decoder checks use an explicit independent 33-byte packet and a
malformed varint. A second packet exercises the full `uint64` range.
Those checks run in the evaluator.

The writer uses runtime storage-overlap checks. Calling it from a
compile-time check reports E0404, because the evaluator cannot observe
native addresses. The C host therefore checks exact output bytes and
all output capacities shorter than the expected packet, plus the exact
fitting capacity, zero and maximum `u32` revisions and malformed input.

Those are different tests with different scopes. The native checks are
not an excuse to remove the request machine's Coax checks or mutation
gate. The build runs the decoder checks before generating the library,
and compilation enforces the loaded request policy's authority checks.

## Perform the effect

The host's sequence is deliberately visible:

1. Start request 1, cancel it, then start request 2.
2. Capture request 2's epoch in the operation record.
3. Encode its preview invocation into a retained 128-byte array.
4. Write the bytes to a temporary file and close it.
5. Read the file into another retained array; decode its revision.
6. Deliver request 1's delayed completion. Coax ignores it.
7. Deliver request 2's completion. Coax stores result `42`.
8. Exercise a failed completion and a timer at its exact deadline.

The host checks every file operation. This small harness uses assertions
to stop on unexpected I/O failures; a UI adapter should instead translate
an expected failure into the request's failed-completion event and render
its state. No Coax procedure opens files or decides which platform queue
to use.

The host keeps both packet buffers alive throughout their use. It copies
the decoded scalar before releasing the storage. With actual asynchronous
I/O, the operation record would retain its buffers until the platform
completion ended, even after cancellation. Chapter 15 explains why an
epoch alone cannot protect memory.

This is a real file round trip, but not crash-safe persistence. There is
no atomic replacement, `fsync` durability promise or recovery log. An app
that stores durable state needs a versioned record, bounded reads,
atomic-write policy and tested restart behavior. Do not persist the
native request struct as an alternative.

## Run the whole path

From the repository root:

```shell
books/coax/examples/ch24_workflow/run.sh
```

It builds and runs both debug and optimized native programs. Each prints:

```jai
file: 33 bytes, revision 2; result 42; stale ignored; failure and timeout checked
```

To add the request mutation gate and native sanitizers:

```shell
BOOK_MUTATE=1 BOOK_SANITIZE=1 books/coax/examples/ch24_workflow/run.sh
```

To also check interoperability, set `PROTOC` to your pinned official
`protoc` executable:

```shell
PROTOC=/absolute/path/to/protoc BOOK_SANITIZE=1 books/coax/examples/ch24_workflow/run.sh
```

`protoc` decodes the emitted file and compares it with the independently
written text fixture. It then encodes that fixture and compares the bytes
with Coax's output. Only if both agree does the script print:

```jai
protoc: both directions agree
```

Everything is built in a fresh temporary directory and removed when the
script exits. The shared book check command also runs this example;
`PROTOC` and `BOOK_SANITIZE` can be supplied there too.

## Worked codec boundary: untrusted planner, `#authority` gatekeeper and reference twin

The same source-unit split solves the heuristic-mutation problem introduced in
[Chapter 23](ch23-verification-boundaries.md). In `coax/lib/encoding/`, LZ77
compression is divided across two files:

1. **Unmarked heuristic proposer (`coax/lib/encoding/lz_planner.coax`):** holds
   the 256-bucket hash chain, lazy-match lookahead, and tunable `LzWeights`
   (`literal_cost`, `match_base_cost`, `dist_penalty`, `lazy_margin`,
   `max_chain`). Every procedure declares `#effects(reads, writes, traps)` (or
   `#effects(reads, traps)` / `#effects(traps)`), and none touches the output
   slice directly.
2. **Narrow `#authority;` gatekeeper (`coax/lib/encoding/lz_gatekeeper.coax`):**
   owns `LzWriter`, `lz_valid_match`, `lz_emit_literal`, `lz_emit_match`, and
   `lz_finish`. `lz_emit_match` checks window bounds and exact byte equality
   against `src` before emitting a match token, falling back to
   `lz_emit_literal` whenever a hint is out of range or mismatches `src`.
3. **Compact `#authority;` Reference-Twin (`lz_decode_ref`):** a ~35-line
   RFC-style token decoder in `lz_gatekeeper.coax` that defines wire validity
   (`LZ_OK`, `LZ_ERR_CORRUPT`, `LZ_ERR_CAPACITY`) for `#forall` round-trip and
   malformed-prefix properties.

[The runnable boundary example](examples/ch24_lz_gatekeeper.coax) exercises all
three pieces together — default compression, inverted heuristic weights paired
with lying `(dist, length)` proposals, and malformed wire prefixes:

<!-- checked-source: examples/ch24_lz_gatekeeper.coax -->
```jai
main :: () {
  msg := "frame:ok;route:alpha;frame:ok;route:alpha;frame:ok;route:alpha!!";
  src: [64] u8;
  for i: 0..<64 { src[i] = msg[i]; }
  wire: [96] u8;
  back: [64] u8;

  // 1. Default heuristic planner emits tokens exclusively through lz_gatekeeper.
  enc := lz_compress(src[..], LzWeights.{}, wire[..]);
  dec := lz_decode_ref(wire[0..<enc.written], back[..]);
  same := dec.error == LZ_OK && dec.written == 64;
  for i: 0..<64 { if back[i] != src[i] { same = false; } }
  print("compressed: % -> % bytes; decoded %\n", src.count, enc.written, same);

  // 2. Deliberately sabotaged weights and lying match hints still decode cleanly.
  bad_weights := LzWeights.{literal_cost = -20, match_base_cost = -50, dist_penalty = -5, lazy_margin = -10, max_chain = 2};
  sab_enc := lz_compress(src[..], bad_weights, wire[..]);
  sab_dec := lz_decode_ref(wire[0..<sab_enc.written], back[..]);
  sab_ok := sab_dec.error == LZ_OK && sab_dec.written == 64;
  for i: 0..<64 { if back[i] != src[i] { sab_ok = false; } }

  w: [1] LzWriter;
  while !w[0].failed && w[0].pos < src.count {
    // Propose out-of-window and mismatching backreferences on every step.
    _ = lz_emit_match(w[..], src[..], wire[..], 999, 50);
    if w[0].pos < src.count { _ = lz_emit_match(w[..], src[..], wire[..], 1, 8); }
  }
  lie_enc := lz_finish(w[..], src[..], wire[..]);
  lie_dec := lz_decode_ref(wire[0..<lie_enc.written], back[..]);
  lie_ok := lie_dec.error == LZ_OK && lie_dec.written == 64;
  for i: 0..<64 { if back[i] != src[i] { lie_ok = false; } }
  print("sabotaged weights and hints decoded: %\n", sab_ok && lie_ok);

  // 3. Malformed wire bytes are classified explicitly by the reference twin.
  trunc_lit := [2] u8.[2, 'A'];
  zero_dist := [4] u8.[0, 'A', 128, 0];
  refused := lz_decode_ref(trunc_lit[..], back[..]).error == LZ_ERR_CORRUPT &&
             lz_decode_ref(zero_dist[..], back[..]).error == LZ_ERR_CORRUPT;
  print("malformed streams refused: %\n", refused);
}
```

<!-- checked-source: examples/ch24_lz_gatekeeper.out -->
```text
compressed: 64 -> 27 bytes; decoded true
sabotaged weights and hints decoded: true
malformed streams refused: true
```

Run the gatekeeper checks, planner checks and zero-survivor mutation pass from
the repository root:

```shell
./coax/bin/coax test coax/lib/encoding/lz_gatekeeper.coax --library
./coax/bin/coax test coax/lib/encoding/lz_planner.coax --library
./coax/bin/coax mutate coax/lib/encoding/lz_gatekeeper.coax --root-only --library --jobs 4
```

`--root-only` mutates only the entry `#authority;` gatekeeper and reference
twin (`233/233` mutants killed, `0` survived), leaving `LzWeights` free to
evolve without brittle constant-pinning assertions.

## Worked stateful endpoint: `struct #invariant`, `@id` capabilities and `#transaction` rollback

Codec gatekeepers guard a byte stream; custody and API endpoints guard mutable
in-memory state across multi-step operations. `coax/lib/state/endpoint_ledger.coax`
shows how `#authority;`, `@id` nominal identifiers (`AccountId`, `CapToken`),
repeatable zero-sizeof `struct #invariant(...)` data contracts, recoverable
`#transaction` blocks, and `#requires` / `#ensures` / `old(...)` contracts
compose on an authenticated credit-hold and two-account settlement ledger:

1. **Nominal identity and transaction-safe refusals:** `AccountId` (`u32`) and
   `CapToken` (`u64`) prevent mixing slot indices, bearer tokens, and nonces,
   while `EndpointErr` is a plain `enum u8` (owning no views, strings, nominal
   IDs, or handles) so every refusal variant can abort `#transaction` scopes.
2. **Multi-step rollback atomicity:** `endpoint_reserve`, `endpoint_release_hold`,
   and `endpoint_settle_transfer` call `endpoint_admit_request` first inside
   `#transaction` — mutating `last_nonce` and `rate_used` before checking hold
   amounts, debiting sender reserves/balances, or validating recipient liveness
   and balance ceilings. Any mid-flight refusal rolls back the earlier nonce,
   rate-counter, and sender balance writes, and `#ensures` checks field-for-field
   equality against `old(...)`.
3. **Zero-cost `struct #invariant(...)` and cross-record conservation:**
   `CreditAccount` and `LedgerSummary` attach repeatable `#invariant(self....)`
   clauses directly inside their struct definitions (`0 <= self.reserved_cents <= self.balance_cents <= MAX_ACCOUNT_CENTS`,
   `self.rate_used <= self.rate_limit`, `0 <= self.total_reserved_cents <= self.total_balance_cents <= MAX_LEDGER_CENTS`,
   `self.committed_ops <= MAX_COMMITTED_OPS`) with zero `size_of` overhead, while
   `ledger_valid` checks cross-record sum conservation (`bal_sum == summary[0].total_balance_cents`
   and `res_sum == summary[0].total_reserved_cents`). Default-initialized values
   satisfy every invariant at rest, and temporary multi-field updates inside
   `#transaction` blocks are checked cleanly at procedure exit after rollback or
   commit.

[The runnable endpoint example](examples/ch24_endpoint_ledger.coax) exercises
authenticated reservation, replay and over-hold refusal, mid-flight rollback on
a frozen recipient, and final settlement conservation:

<!-- checked-source: examples/ch24_endpoint_ledger.coax -->
```jai
main :: () {
  accounts: [2] CreditAccount;
  summary: [1] LedgerSummary;
  alice := AccountId.{value = 0};
  bob   := AccountId.{value = 1};
  t_alice := CapToken.{value = 0x5150_cafe_0001};
  t_bob   := CapToken.{value = 0x5150_cafe_0002};

  #assert is_ok(endpoint_init_account(accounts[..], summary[..], alice, t_alice, 4));
  #assert is_ok(endpoint_init_account(accounts[..], summary[..], bob, t_bob, 4));
  #assert is_ok(endpoint_deposit(accounts[..], summary[..], alice, 2500));
  #assert is_ok(endpoint_deposit(accounts[..], summary[..], bob, 1000));

  // 1. Authenticated reserve holds 900 cents; replay of nonce 1 and over-hold refuse cleanly.
  avail := endpoint_reserve(accounts[..], summary[..], HoldReq.{account = alice, token = t_alice, nonce = 1, amount_cents = 900}) or_else -1;
  replay_refused := is_err(endpoint_reserve(accounts[..], summary[..], HoldReq.{account = alice, token = t_alice, nonce = 1, amount_cents = 100}));
  over_hold_refused := is_err(endpoint_reserve(accounts[..], summary[..], HoldReq.{account = alice, token = t_alice, nonce = 2, amount_cents = 1700}));
  print("reserve: available % cents; replay and over-hold refused: % (nonce %, rate %)\n",
        avail, replay_refused && over_hold_refused, accounts[0].last_nonce, accounts[0].rate_used);

  // 2. Freeze recipient mid-flight: sender debit, nonce, and rate counter roll back atomically.
  #assert is_ok(endpoint_set_active(accounts[..], summary[..], bob, false));
  aborted := endpoint_settle_transfer(accounts[..], summary[..], TransferReq.{src = alice, dst = bob, token = t_alice, nonce = 2, amount_cents = 600});
  rolled_back := is_err(aborted) &&
                 accounts[0].balance_cents == 2500 &&
                 accounts[0].reserved_cents == 900 &&
                 accounts[0].last_nonce == 1 &&
                 accounts[0].rate_used == 1;
  print("frozen-recipient settlement rolled back: %\n", rolled_back);

  // 3. Re-enable recipient, settle 600 cents from hold, and release remaining 300-cent hold.
  #assert is_ok(endpoint_set_active(accounts[..], summary[..], bob, true));
  ops := endpoint_settle_transfer(accounts[..], summary[..], TransferReq.{src = alice, dst = bob, token = t_alice, nonce = 2, amount_cents = 600}) or_else 0;
  final_avail := endpoint_release_hold(accounts[..], summary[..], HoldReq.{account = alice, token = t_alice, nonce = 3, amount_cents = 300}) or_else -1;
  print("settled op %: alice % (avail %), bob %, total % reserved %\n",
        ops, accounts[0].balance_cents, final_avail, accounts[1].balance_cents,
        summary[0].total_balance_cents, summary[0].total_reserved_cents);
}
```

<!-- checked-source: examples/ch24_endpoint_ledger.out -->
```text
reserve: available 1600 cents; replay and over-hold refused: true (nonce 1, rate 1)
frozen-recipient settlement rolled back: true
settled op 4: alice 1900 (avail 1900), bob 1600, total 3500 reserved 0
```

Run the evaluator/native differential checks and zero-survivor mutation pass
from the repository root:

```shell
COAX_NATIVE_CHECKS=compare ./coax/bin/coax test coax/lib/state/endpoint_ledger.coax --library
./coax/bin/coax mutate coax/lib/state/endpoint_ledger.coax --library --jobs 4
```

Every `#authority;` procedure satisfies both `entered` (`E0380`) and `committed`
(`E0948`) non-vacuity bits across `#test` and `#forall` adversarial request
streams, killing `183/183` mutants with `0` survivors.

## Continue into a real fallible request

The protobuf exercise remains a small independently checkable boundary. The
production continuation uses the same sequence across these chapters:

| Chapter | Concrete boundary |
| --- | --- |
| [6](ch06-memory.md) | Canonical request owner, live wire buffers and a separately backed snapshot |
| [7](ch07-errors.md) | Handled Result values and the real file adapter's once-only cleanup |
| [15](ch15-asynchronous-work.md) | System One start, polling, terminal selection, cancellation and discard |
| [20](ch20-interop.md) | Generated headers/defaults and native process/file effects |
| 24 | The actual Lab validates a decision, routes it and copies the displayed transcript |

The consumer is
[lab.coax](https://github.com/OpenAgentsInc/openagents/blob/main/coax-libs/agent/engine/lab.coax),
using the shared
[typed adapter](https://github.com/OpenAgentsInc/openagents/blob/main/coax/lib/systemone/outcomes.coax).
The checks use offline process observations and a fixed answer; no live model,
payment, credential or remote service is needed. A malformed HTTP 200 answer
fails application validation. HTTP refusal, timeout, spawn failure and
cancellation are distinct paths. Only the explicit no-connection outcome uses
the existing alternate door; an unknown outcome never means safe retry.

An old ticket cannot act on a later request or an unrelated child that reused
the process slot. After terminal snapshot, overwriting the wire bytes must not
change the decision details already copied into the transcript. These are
independent consumer oracles, beyond merely exercising a policy helper.

The [retained verification record](https://github.com/OpenAgentsInc/openagents/blob/main/docs/verification/coax-outcomes-12625-2026-11-02/README.md)
names the exact compiler, source closure, diagnostics and O0/O2/sanitizer
observations. Read its application limits too: a qualified source projection
is component evidence, and does not erase a whole-desktop compiler refusal.
Physical-device measurements, frame budgets and independent frozen-reference
review remain separate R0 gates. General linear ownership, a scheduler and
remote exactly-once effects are outside this bounded request protocol.

## Follow the same seam into the app

The current iOS app uses this shape with richer native adapters:

- `home.coax` imports `ios-home`, admits the resource and emits the
  existing HUD invocation through generated codecs.
- `camera.coax`, `player.coax` and `grid.coax` decide movement and
  presentation values; the native host owns input and Metal objects.
- `haunt.coax` owns local Haunted House behavior, editing and protocol
  documents; `haunt-buffer.coax` independently admits GPU spans, and
  `haunt-light.coax` supplies shader math. Local documents and invitations
  do not imply that the retired public-world services are available.

The actual app's verification entry points are documented in
[apps/ios/README.md](https://github.com/OpenAgentsInc/openagents/blob/main/apps/ios/README.md)
and
[metaverse/worlds/haunt/verification.md](https://github.com/OpenAgentsInc/openagents/blob/main/metaverse/worlds/haunt/verification.md).
The capstone does not run those device or simulator tests for you.

When extending it, keep the same discipline. Add a contract before a new
interchange value, checks before decisions, native tests for effects and
storage, and a measured workload before a speed claim. The next useful
step is a real feature crossing this seam, not an unbounded framework
around the demonstration.

# Working in mhost

<!-- adlc:begin -->
## Working under harness

This repository is gated: a change counts as verified when `harness gate` says so, from git state
and a receipt alone. Four verbs keep a work block inside that gate.

1. **Verify before you push.** `harness verify` runs the contract (the `adlc-verify` recipe) and
   writes the receipt the gate reads. A push without a receipt for the current tree is refused unless
   finish extended the receipt to it through `harness-quick`, or `harness verify --quick` did. With no receipt at all, a push of a
   non-code branch (only Markdown and block files since its merge base) is accepted on a merge-base extension.
2. **Commit failing tests first.** Record the tests of a work block while they still fail, with the
   trailer `ADLC-Baseline: <sha of the previous HEAD>`. From that commit on they are protected.
3. **Explain a deleted or changed test.** A protected test that is removed, renamed or weakened
   needs the trailer `ADLC-Test-Change: <path> -- <reason>` in the commit that changes it, or in a
   later commit of the same branch. A skip marker is refused whatever the reason. Operator
   approval is needed only for a protected-test change tamper names `deleted`, `renamed away` or
   `assertions lowered`; a `changed` one lands with its trailer.
4. **Record the independent review.** After a reviewer with no model of the change has read the
   range, append the result with `harness record review ...`; finishing needs a review with no blockers.

A feature's documents live in `specs/features/<name>/`: `intent.md` (or `bug.md`), required and approved before the spec, `spec.md`, `plan.p<N>.md` (one per phase), and
what its work leaves, `report.md` and `review.md`.

A branch carries one feature with all its phases, and `harness next` reports `complete` only
after the last phase is built, reviewed and finished.

A fresh checkout runs `just adlc-setup` first: it installs the pinned tools the contract calls.

Two commands answer where a work block stands: `harness explain <term>` defines any word the tool
prints, and `harness next` names the due step (spec, implement, verify, review, finish), which the skill
`/harness-process:cycle` runs until a decision halts it; `harness feature finish` lands a `feature/<name>` branch.

The product's requirements live in `specs/prd.md`: `/harness-process:discover` writes and updates it, run by
hand and never named by `harness next`; `/harness-process:outcome` judges a row whose measuring window has
closed: you call it when `harness next` or `harness status` prints an `outcome due` line.

Every command exits 0 verified, 1 refuted, 2 could not check. A 2 is never turned into a 0.
<!-- adlc:end -->

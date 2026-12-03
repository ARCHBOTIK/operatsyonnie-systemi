# SP-015: Causal conflicts without wall-clock winners

A revision names its parent revisions in the same vault and record. The
current versions are the leaves of the resulting graph. Retain all concurrent
leaves instead of selecting by device time. Changes to different records are
independent. Parent references and ciphertext still need authentication by
the integration layer before passing them to this model.

When a conflict is opened, capture the complete set of visible leaves.
Resolve by choosing a version or merging fields in the unlocked client,
encrypting an output and referencing all reviewed leaves. Compare that set
again at local commit. If a new branch arrived while the screen was open,
request another review. Replicas accept a remote resolution over its original
parents without deleting unrelated concurrent leaves. A missing parent
prevents partial application; the caller must fetch/retry it. Duplicate
deliveries of an identical revision are harmless; changed content with the
same ID is not a retry.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` in
`experiments/causal_merge`. Six tests cover all arrival orders for two
independent edits of the same record, independent records, converging after a
manual resolution, stale review, incomplete/cyclic history and invalid
parent/identity scope. Logical Android and Windows replicas are synthetic.
The prototype does not consume wall time, so clock skew cannot pick a winner;
it is not a device clock or UI acceptance test.

The in-memory reference is single-owner and neither survives restart nor
implements encryption, network transfer, background work, or the user's
merge interface. A transactional database must provide the same atomic
check-and-apply boundaries when wired to SP-014 and app UI.

# Forking Without Multiplying Authority
## Security semantics for persistent virtual machines

Working paper · January 2027 · preliminary executable models

### Abstract

A developer prepares a machine with a private checkout and permission to publish one release. An agent forks it to explore twenty changes. Which copies may publish? Can the winning copy regain a spent permission by restoring its starting state? Can a rejected branch influence what the winner observes?

We propose a semantics that separates three kinds of state. Machine contents travel with a snapshot. Restrictions travel with the information they protect. Authority to affect the outside world remains under current administrative control. We explore this distinction with four small executable models. For a single leaf replacement in a 32,767-node immutable tree, the checker computes 15 new structural summaries. In bounded experiments, retaining labels prevents the modeled unauthorized releases and a shared ledger bounds accepted debits under restoration. These results establish feasibility for small abstractions. Whether comparable guarantees can be enforced efficiently for native machines remains open.

### 1. Why a fork is a security event

A fork duplicates a past. That past may include a successful authentication, a confidential computation and a decision to send money. Those facts have different implications for a descendant. The authentication may have expired. The computation remains confidential. The money may already have moved.

Treating every field as ordinary checkpoint data makes these distinctions difficult to express. Treating every fork as a fresh machine discards the expensive preparation that made branching useful. Our question is which facts can safely survive a fork, and who must establish the others again.

We study Snowglob as a candidate implementation. Its persistent page map shares subtrees, its execution engine mediates native guest execution, and its verification suite combines local proofs, model checking and trace checks. The accompanying models live alongside that suite and run independently of the engine.

### 2. Scope and assumptions

A tenant may request forks and restores in any order allowed by the service. A guest may retain any information it receives. We assume a trusted controller binds each request to a security domain and mediates all modeled releases and debits. The controller and current policy are outside the guest snapshot. We assume atomic serialized transitions in the experiments.

We study explicit outputs, memory contents and accepted operations. Timing, availability, speculative hardware effects, malicious hosts and controller compromise are outside the model. In particular, a proof about a controller would say little about isolation if another path could exercise the same authority. Establishing complete mediation is a separate implementation obligation.

### 3. Semantics

Let a branch hold a persistent root R and a confidentiality label L. Let the controller hold a lineage identifier g, current policy P and resource ledger B. A snapshot contains R and L and a controller-validated association with g. A caller cannot choose a new lineage by editing a snapshot.

| Transition | Machine state | Controller obligation |
|---|---|---|
| Fork | Share the root and inherit its restrictions | Bind both descendants to the same budget unless a subdivision is recorded |
| Read protected input | Extend state and join its label with the input label | Check current read permission |
| Restore | Reconstruct the saved root and its restrictions | Reauthorize under current policy and retain current spending |
| Release | Propose an output and destination | Check information flow and current authority |
| Destroy | Retire the local root | Retain unresolved obligations until settled |

Restoring clean bytes is insufficient if a confidential computation selected which bytes to restore. A full implementation must account for control dependencies, including the selector and orchestrator. Our small label experiment covers only direct data dependence.

For a fixed allocation A with no replenishment, require

    available + reserved + consumed = A

All terms are nonnegative. Fork and restore leave the sum unchanged. Reservation moves an amount from available to reserved. Settlement moves it to consumed. Cancellation returns it only after the operation is known to have no effect. Induction over these transitions establishes conservation for the abstract ledger. A timeout alone supplies no such knowledge. The executable model combines reservation and settlement into one debit.

### 4. Four experiments

#### 4.1 Proof-carrying forks

We use a binary immutable tree whose leaves identify data domains. A node summary is the union of the domains below it. A trusted cache retains summaries by object identity. Each check compares the root summary with the current permitted set. The test changes a leaf to a disallowed domain and separately changes policy on an unchanged root. Both must be refused.

For depth d, a complete tree contains 2^(d+1) − 1 nodes. Replacing one leaf creates d+1 nodes along its path. Every off-path subtree retains identity. This explains the measured counts without implying proportional wall-clock speedup. Set unions, lookups, retention and invalidation also cost work.

| Depth | Initial summaries | New summaries after one replacement |
|---:|---:|---:|
| 6 | 127 | 7 |
| 10 | 2,047 | 11 |
| 14 | 32,767 | 15 |

This is a precursor to proof-carrying forks. It carries cached structural facts only. Exclusive write permission depends on other live roots and outstanding mappings, so the structural cache cannot certify it. The next experiment should compare a separate current ownership witness against a complete traversal after each transition. Abandon the optimization if invalidation routinely touches the whole machine.

#### 4.2 Counterfactual isolation

Run each six-step history twice. At each step either the observed branch or a sibling toggles one of two cells. In the first world sibling actions are skipped. In the second they execute. Compare the observed branch’s two cells after every step. Separate copies produced zero differing transcripts among 4,096 histories. A control that aliases the arrays produced 4,032. The remaining 64 histories contain no sibling operation.

This tests the sensitivity of the comparison. The production question is whether eager copies and persistent copies of a deterministic workload produce equivalent authorized observations. Begin with identical recorded inputs and explicit logical steps. Declare allowable differences before collecting results.

#### 4.3 Reversible information-flow control

Each step reads private bytes, saves a checkpoint, restores it or attempts public output. An independent oracle inspects whether the toy payload contains private bytes. Carrying the restriction with the checkpoint produced zero histories with unauthorized output. Clearing the restriction on restore produced 121 out of 4,096. We count each history at most once.

A useful extension must also demonstrate permitted public outputs. A system that refuses everything passes a confidentiality-only test. Measure the fraction of legitimate tasks completed and include selection-dependent flows before generalizing the result.

#### 4.4 Authority conservation

Two branches share an initial allowance of two units. Each step debits either branch, restores the second branch from its initial checkpoint or replaces it with a fork of the first. Across 4,096 histories the external balance admitted at most two debits. A rewindable branch-local balance admitted as many as five.

This measures accepted unit operations in a sequential model. Production evaluation needs durable reservations, duplicate request handling, interrupted settlement and recovery. A local debit cannot guarantee exactly-once execution at an independent service.

### 5. Evaluation plan for Snowglob

| Experiment | First integration point | Decision criterion |
|---|---|---|
| Evidence reuse | [Page map](../map/README.md) and [ownership checker](../book/README.md) | Match a full reference traversal and measure peak retained metadata and p99 fork latency |
| Counterfactual execution | [Page traces](../pages/README.md) | Match projected observations under controlled inputs and report inconclusive runs separately |
| Information flow | [Network broker](../../docs/NETWORK.md) with a synthetic sink | Reject restricted outputs while permitting expected clean outputs |
| Authority | Controller-owned mock service outside snapshots | Preserve conservation through retries, concurrent branches and restart |

Start with the paired execution harness. It supplies a reference for evaluating subsequent optimizations. Vary tree depth, fan-out, dirty fraction and branch lifetime independently. Report the full distribution of overhead against the existing runtime, including disposal costs. If metadata scales with all historical nodes, cheap fork latency may merely defer cost to reclamation.

### 6. Related work and contribution

[Restoring Uniqueness in MicroVM Snapshots](https://arxiv.org/abs/2102.12892) studies state that must diverge after cloning. [Nickel](https://jamesbornholt.com/papers/nickel-osdi18.pdf) develops operating-system noninterference verification. [Trace validation with TLA+](https://arxiv.org/abs/2404.16075) relates implementation executions to specifications. [Information-flow control for agents](https://arxiv.org/abs/2505.23643) examines agent planning under data restrictions. [Budget conservation in distributed delegation](https://arxiv.org/abs/2610.00349) treats failures beyond our sequential ledger.

Our proposed contribution is a common fork and restore semantics connecting these obligations, plus an empirical investigation of which isolation facts can be reused across a persistent machine tree. The experiments do not establish priority or a compositional security theorem.

### 7. Conclusion

A useful fork should preserve the work already done, the restrictions attached to that work and the accounting for actions already taken. These obligations have different lifetimes. The central open question is whether a small independent checker can maintain all three at a cost that tracks the changes between branches.

### Reproduction

From this directory run `python3 experiments.py`. Python 3.8 or later, standard library only. Each history experiment enumerates all 4^6 sequences of its own four actions. The controls are intentionally different toy policies. No result describes a defect in Snowglob. No native runtime benchmarks or formal proof runs were performed for this draft.

Repository baseline: `8070355d70f677cc48dc3d3612dd49dacd51fe32`.

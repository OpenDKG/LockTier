# R57 verification record

Lean 4 (`code-proof`) formal verification of `AgentSecretVault` discovered **2 counterexamples** during `R57` (scrub-marker self-containment and fixed-point removal). Both invariants were patched in source, after which the Lean 4 proof and native difftest (`R57SecretScrubPoC` / `R57Difftest`) passed.

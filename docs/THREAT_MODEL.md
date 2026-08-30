# Threat model

PolicyDeadlock targets an operational failure that grows with agent governance: multiple independently reasonable policies can compose into an impossible mandate. Agents may then loop, burn tokens, repeatedly ask for permission, or attempt workarounds.

The linter detects contradictions before the model is invoked. It is not an enforcement engine and does not understand arbitrary natural-language rules. Machine-readable policy coverage remains the caller's responsibility.

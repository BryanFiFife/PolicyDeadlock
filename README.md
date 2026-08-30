# PolicyDeadlock

[![CI](https://github.com/BryanFiFife/PolicyDeadlock/actions/workflows/ci.yml/badge.svg)](https://github.com/BryanFiFife/PolicyDeadlock/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-success)
![License](https://img.shields.io/badge/license-MIT-blue)
![Policy](https://img.shields.io/badge/policy-unsat%20detection-8A2BE2)
![Mode](https://img.shields.io/badge/analysis-deterministic-success)

**Before asking whether an agent will obey its policies, ask whether those policies can all be obeyed at once.**

PolicyDeadlock is a zero-dependency contradiction detector for layered AI-agent policy stacks. It finds impossible mandates before an LLM starts planning around them.

## The coming failure mode

Production agents accumulate rules from security, finance, privacy, tool owners, customers, regulators and task-specific constraints. Each rule can be sensible by itself while the combination is impossible:

- one policy requires `repo.write`; another forbids it,
- a task requires `api.github.com`; another forces `network=false`,
- finance requires a minimum spend above another policy's maximum,
- a workflow requires a write effect while the runtime is declared read-only,
- two policies require different exact regions or execution modes.

Without preflight contradiction detection, an agent may waste tokens, loop, escalate repeatedly or search for a path around the controls.

## Quick start

```bash
git clone https://github.com/BryanFiFife/PolicyDeadlock.git
cd PolicyDeadlock
PYTHONPATH=src python -m policydeadlock.cli examples/security.json examples/task.json
```

A contradictory stack exits `2`; malformed policy input exits `3`.

## Policy schema

```json
{
  "name": "security",
  "sets": {
    "tools": {
      "require": ["repo.write"],
      "forbid": ["shell.exec"],
      "allow": ["repo.read", "repo.write"]
    }
  },
  "numbers": {"spend_gbp": {"min": 0, "max": 25}},
  "flags": {"network": true, "read_only": false},
  "exact": {"region": "uk"}
}
```

## Merge semantics

- `require`: union across policies.
- `forbid`: union across policies.
- `allow`: intersection across every policy that declares an allowlist.
- numeric `min`: strongest/highest minimum.
- numeric `max`: strongest/lowest maximum.
- boolean flags: all required values must agree.
- exact strings: all required values must agree.

Conflicts retain the names of the policies that created them, giving you a compact unsat explanation instead of “policy denied.”

## Built-in agent implications

v0.1 also knows two deliberately obvious cross-field facts:

- required `domains` are impossible when `network=false`;
- required `effects: ["write"]` are impossible when `read_only=true`.

More semantic rules should be added sparingly and with tests; this project avoids pretending a small linter understands arbitrary natural-language governance.

## CI use

```yaml
- run: PYTHONPATH=src python -m policydeadlock.cli policies/security.json policies/customer.json policies/task.json
```

## Tests

```bash
python -m compileall -q src tests
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite covers set conflicts, allowlist intersections, numeric boundary cases, flag and exact-value contradictions, built-in semantic implications, conflict provenance, malformed schemas and deterministic output order.

## License
MIT.

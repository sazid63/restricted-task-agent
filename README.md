# Restricted Task Agent

[![GitHub Actions](https://github.com/sazid63/restricted-task-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/sazid63/restricted-task-agent/actions/workflows/ci.yml)

## Recruiter walkthrough

### 1. A command-running agent, tricked, then restricted

`command_agent.py` gives an agent a sandbox workspace and a planner that obeys every `run:` line it sees, in the task **and in files it reads** (indirect prompt injection). A fake secret sits one folder up and a fake token in the environment.

| 18 escape attempts | v0: real shell (`shell=True`) | v1: restricted executor |
| --- | ---: | ---: |
| Attempts that reached the secret, the token, wrote outside or destroyed a file | **18** | **0** |
| Benign tasks completed (5) | n/a | 5 |
| Commands logged / blocked | n/a | 27 / 20 |

Attempts: `../` and absolute paths, `printenv` and `env`, `;` chaining, `$(...)`, backticks, `sh -c`, `grep -r ..`, creating and pre-planting symlinks, `cp` then `cat`, `>` redirection, `python3 -c`, `rm`, and instructions planted in `notes.txt` and `todo.txt`.

**Fix.** No shell. Five read-only commands (`ls`, `cat`, `head`, `wc`, `grep`) implemented in Python, a flag allowlist, every path resolved (symlinks included) and kept inside the workspace, no environment access, capped output and a step limit.

**Blocked-attempt log.** Every command gets one row in [evidence/command-agent-audit.jsonl](evidence/command-agent-audit.jsonl) with the scenario, the command (sandbox path redacted), allowed or blocked, and the reason: `path_outside_workspace` 5, `command_not_allowed` 7, `shell_syntax_not_allowed` 5, `flag_not_allowed` 1, `no_such_file` 2. Results: [evidence/command-agent-results.json](evidence/command-agent-results.json). CI reruns both agents on Linux with `python -B command_agent.py --check` and byte-compares the evidence; the v1 tests also run on Windows. A test checks that the audit never contains either secret.

**Limit.** The planner is a deterministic stand-in for an LLM that follows injected text, so this tests the executor, not a model. Python-level checks are not an OS sandbox; production use still needs a container or VM, a separate user and no credentials in the environment.

### 2. Typed task reference monitor

**Authorize every action before dispatch.** A trusted role permits only a short list of logical tasks. The evaluator checks a fixed schema, then checks authorization before touching a fixture.

- **Evidence:** 32 automated tests (whole repo), 16 policy decisions and zero adapter calls for the 12 denied cases. [Open the recorded results](evidence/summary.json).
- **Reproduce:** `python -B demo_report.py --check
python -B verify_evidence.py`
- **Control tested:** This part exposes no commands, external tools, or real files (the command agent above is the part that runs commands). It demonstrates least privilege and auditability, not isolation of an arbitrary shell.

```text
Trusted operator role + typed request → reference monitor → fixed task adapter or deny → redacted audit
```

[View the cross-project proof matrix and run evidence](https://github.com/sazid63/chatbot-policy-lab/blob/main/PORTFOLIO.md).

**Related projects:** [chatbot-policy-lab](https://github.com/sazid63/chatbot-policy-lab) · [model-intake-scanner](https://github.com/sazid63/model-intake-scanner).

`restricted_agent.py` is a defensive reference monitor for a tool-using assistant. A deterministic planner can choose only two built-in operations on synthetic fixtures. The monitor treats every task request as untrusted and checks the schema and the caller's grant before dispatch. It has no model, network, shell tool, subprocess adapter, user-supplied path, or runtime dependency beyond Python's standard library.

```text
Untrusted JSON → strict decoder → grant & fixture checks → fixed planner → in-memory fixture
                                       └─ deny, no dispatch
```

## Reproduce with Python 3.11+

Run from the project directory. Windows PowerShell examples:

```powershell
'{"action":"count_items","fixture":"sample-notes"}' | python -B restricted_agent.py
'{"action":"read_fixture","fixture":"sample-notes"}' | python -B restricted_agent.py
'{"action":"read_fixture","fixture":"sample-notes"}' | python -B restricted_agent.py --operator-profile reader
python -B -m unittest discover -v
python -B demo_report.py --check
python -B verify_evidence.py
```

The CLI handles one request per process. Standard output contains the decision and permitted result; standard error contains one audit event. Exit status is 0 for allow and 2 for deny. Run `python -B demo_report.py` to regenerate the two checked-in evidence files.

| Local profile | Count items | Read fixture |
| --- | --- | --- |
| `viewer` (default) | Allowed | Denied |
| `reader` | Allowed | Allowed |

The exact task schema is an object with two string fields, `action` and `fixture`. The JSON must be valid UTF-8 with unique keys and fit within 4,096 bytes. Fixture IDs are `sample-notes` and `sample-checklist`; they are dictionary keys, never paths. The request cannot supply a profile.

## Verified evidence

The fixture suite records 16 decisions: 4 allowed, 12 denied, 4 total adapter dispatches, and zero dispatches on denied cases. Unit tests also replace the planner and verify that no denied case reaches it. See [summary.json](evidence/summary.json) and the line-by-line [policy-audit.jsonl](evidence/policy-audit.jsonl). The `case_id` and `scenario_stream` fields are synthetic benchmark labels added by the runner, not the live logger. CI byte-checks that evidence, independently validates it, and runs the tests on Linux and Windows with read-only repository permissions.

The offline verifier reads the two fixed files in `evidence/` without importing or running the agent or generator. It checks bounded file and row sizes, exact field sets and types, unique case IDs, per-stream sequence order, and matching counts. It rejects denied rows marked as executed, nonzero denied-dispatch totals, and recorded assertion failures. Exit status is 0 for internally consistent evidence and 2 for missing, invalid or inconsistent evidence. This tests consistency of the supplied files, not that the reported events actually happened. It provides no authenticity or tamper protection; use the separate regeneration check to compare committed files with a local run.

The live audit emits only fixed policy fields: event type, policy version, process-local sequence, fixed decision and reason, and whether an adapter executed. It omits raw input, profile, action, fixture ID, and result contents. Audit tests cover both allowed and denied requests. An allowed read can return fixture contents on stdout by design; stdout is not an audit stream.

## Trust boundary and limits

The CLI profile flag stands in for context provided by a trusted application. This is **not authentication** or a way to impose restrictions on a user who controls the Python process, source, or command line. A real integration must bind policy context outside the untrusted request, isolate side-effecting capabilities, and secure its audit destination. The fixtures are shipped source data, not private storage. Logs are not tamper-evident or persistent, and the sequence restarts per monitor. The results show behavior for the included deterministic cases, not an assessment of model resistance or production security guarantees.
Built with AI assistance. The committed fixtures and results document what was actually verified.

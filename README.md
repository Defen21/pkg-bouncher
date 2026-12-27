# pkg-bouncer

Checks npm packages for malware **before** they are installed. Package code is read as text in memory, never executed.

Needs Node.js 20+ and npm. No dependencies, account or API key.

    $ node pkg-bouncer.mjs axios@1.14.1
    BLOCK axios@1.14.1
      [known malware] axios@1.14.1 MAL-2026-2307: Malicious code in axios (npm).
      https://osv.dev/vulnerability/MAL-2026-2307

| Result | Exit code | Meaning |
|---|---|---|
| `PASS` | 0 | No sign of malware found. Not a guarantee. |
| `BLOCK` | 1 | Malicious. Evidence is shown and checking stops. |
| `REVIEW` | 2 | Suspicious, a person should decide. |
| `ERROR` | 3 | Could not be checked. Do not install. |

## How it works

1. Looks up the package and all its dependencies in the [OSV](https://osv.dev) malware records.
2. Compares the package with its previous version: new install scripts, GitHub or brand-new dependencies, obfuscated code, new access to secrets, network or shell.
3. Looks for payloads disguised as certificates and decoded text passed to `eval`.

## Results

Measured in December 2026 on real malicious packages from the [DataDog malicious packages dataset](https://github.com/DataDog/malicious-software-packages-dataset) and on the latest releases of popular npm packages. Samples were read as text in memory and never run.

### Detection rules alone, without OSV

This is the case that matters for new malware that nobody has reported yet.

| Tested | `BLOCK` | `REVIEW` | `PASS` |
|---|---|---|---|
| 70 hijacked updates of legitimate packages | 65 (93%) | 5 (7%) | **0** |
| 146 popular safe packages | **0** | 7 (5%) | 139 (95%) |

### OSV lookup alone

| Tested | Listed as malware |
|---|---|
| 95 hijacked updates | 92 (97%) |
| 200 packages that were malicious from the start | 174 (87%) |
| 151 popular safe packages | 0 |

These samples are already public, so OSV looks better here than it would in the first hours of an attack.

### Compared with only checking install scripts

| Attack path | Real example | Install script check | pkg-bouncer |
|---|---|---|---|
| Malicious install script | `eslint-config-prettier` 10.1.7 | Seen | Seen |
| New malicious dependency | `axios` 1.14.1 | Missed | Seen |
| Dependency on a GitHub commit | `echarts-for-react` 3.0.7 | Missed | Seen |
| Code added to a normal file | `node-ipc` 12.0.1 | Missed | Seen |
| Payload disguised as a certificate | `selfsigned-generator` 1.0.0 | Missed | Seen |

24 of the 95 hijacked updates (25%) had no install script at all.

### Case study: `selfsigned-generator`

This package hid JavaScript inside `sample/cert.pem` and ran it with `eval` when its function was called. It was published on 24 September 2026 and listed in OSV on 26 November 2026, a gap of about two months. The disguised certificate rule blocks version 1.0.0 without OSV.

### Cost for an AI agent

| Approach | Approximate tokens |
|---|---|
| Agent investigates one package by hand | 15,000 to 25,000 |
| Agent runs pkg-bouncer and reads the result | 500 for the first check, 200 after that |
| Claude Code hook, package is safe | 0 |

Token counts are estimates from text length, not measured usage.

### How to read these numbers

- The `selfsigned-generator` rule was written from that sample, so catching it is expected. The GitHub dependency rule was also added after studying missed samples.
- Some test samples come from the same attack campaigns as the samples used to design the rules. Results on a new campaign may be lower.
- 25 hijacked and 5 safe packages were not measured with this version because downloads timed out.
- First releases have no earlier version to compare with and are harder to judge. An early prototype, using rules alone, let 25% of 200 such malicious packages through.

## Use with AI coding agents

`SKILL.md` tells an agent when to run the check and how to act on the result.

For Claude Code, install it as a skill:

    git clone https://github.com/Defen21/pkg-bouncher.git ~/.claude/skills/pkg-bouncer

To check every install command automatically, add this to `hooks.PreToolUse` in `~/.claude/settings.json`, with your own home folder:

```json
{
  "matcher": "Bash|Monitor",
  "hooks": [{
    "type": "command",
    "command": "node",
    "args": ["/home/YOU/.claude/skills/pkg-bouncer/hook.mjs"],
    "timeout": 180
  }]
}
```

The hook covers npm, npx, pnpm, yarn and bun.

## Limits

- Dependencies are matched against known malware only; their code is not scanned.
- Only the public npm registry is supported.
- Installs started from inside another script are not seen by the hook.
- The rules are heuristics: new malware can get past them, and safe packages can be flagged.

## Tests

    node --test test.mjs

## License

MIT

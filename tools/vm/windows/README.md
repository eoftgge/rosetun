# Windows VM Runners and Check Catalogs

Autonomous Windows matrices with independent wire-level leak observation run in the isolated
QEMU/KVM lab — see [../matrix/docs/WINDOWS.md](../matrix/docs/WINDOWS.md) (`windows-list`,
`windows-failure`, `windows-lockdown`, `windows-proxy`, `windows-lan`, `windows-upgrade`,
`windows-protocols`, `windows-twohop`).

## Directory contents

- **`guest/`** — autonomous PowerShell 5.1 runners (`run-windows-*.ps1`, `lib.ps1`,
  `failure-probes.ps1`) executed inside the QEMU lab VM via read-only ISO delivery.
- **`RosetunListResults.psm1`** — shared structured result recorder imported by the guest runners.
- **Check catalogs** — `list-checks.json` (11), `failure-core.tsv` (132), `lockdown-core.tsv` (72),
  `proxy-checks.json` (46), `lan-core.tsv` (72), `upgrade-checks.json` (45),
  `protocols-checks.tsv` (17), `two-hop-scenarios.tsv` (40).
- **`tests/`** — offline PowerShell AST and result-recorder tests (no VM required).

## Offline PowerShell tests (no VM required)

```powershell
pwsh -NoProfile -File tools/vm/windows/tests/Test-RosetunScriptArguments.ps1
pwsh -NoProfile -File tools/vm/windows/tests/Test-RosetunListResults.ps1 -Directory target/synthetic-list-001
```

# Security scope and checks

This is an educational scanner, not a replacement for endpoint protection. It
matches known hashes and limited heuristics; a clean result does not establish
that a file is safe. Incomplete scan scope is included in CLI, GUI and HTML
reports.

Quarantine tests exercise interrupted copies, flush failures, altered sources,
existing destinations, missing journals and orphaned payloads. Recovery retains
the payload until a destination has been durably written. Filesystem durability
and concurrent access depend on the operating system and filesystem; tests on
one platform do not establish behavior on the others.

## Trust boundaries and private data

- **Detection vs. quarantine integrity.** Signatures decide *whether* a file is
  flagged; that sensitivity is limited and is not a security guarantee.
  Quarantine integrity is separate. `Quarantine.add` accepts only regular,
  non-symlink files and writes a recovery journal before moving anything.
  Payloads (0400) and journals (0600) live in 0700 directories, and a restore
  never overwrites an existing path.
- **What leaves the scanner.** CLI/JSON output, HTML reports and the audit log
  contain absolute file paths, which usually include the account name. They
  also contain SHA-256 hashes and finding names, but never file contents. HTML
  reports list only detections and errors; JSON lists every scanned file.
  A new audit log is created as 0600 in a 0700 directory. Existing logs keep
  their mode, so check them with `ls -l` if they were created by an older
  version.
- **Demos and bug reports.** Use synthetic files in a neutral directory, for
  example `/tmp/top-antywir-demo` (as in the README demo), and run with a
  throw-away `HOME` so reports and logs do not show your account name or
  history. Review a report before sharing it.

The Security workflow audits runtime, development and packaging dependencies
with pip-audit, scans Python with CodeQL security-extended queries and scans Git
history with Gitleaks. Dependency findings fail the job without an allowlist.
Check the latest commit's Actions results before release; adding a workflow is
not evidence that its remote checks have passed.

A local Bandit review on 2026-11-06 found subprocess warnings for explicit argv
calls to platform schedulers/file managers (no shell), plus temporary-directory
warnings for the **read-only scan roots** in `targets.py`. Those roots do not
create temporary files. The subprocess helpers assume a trusted user environment,
including PATH. They must not be used as a privileged service accepting commands
from an untrusted caller. No global Bandit exclusions have been added.

Report suspected vulnerabilities privately through GitHub's security reporting
feature when available. Do not attach private files, credentials or real malware
to public issues; use harmless minimal reproductions.

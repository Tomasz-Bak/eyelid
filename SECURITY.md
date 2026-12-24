# Security Policy

Eyelid runs as root, loads eBPF programs and is meant to produce tamper-evident evidence, so
security reports are welcome and handled with priority.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting:
**Security** tab of [Tomasz-Bak/eyelid](https://github.com/Tomasz-Bak/eyelid) → **Report a
vulnerability**. Do not open a public issue for a vulnerability.

Include what you can of:

- the affected component (`eyelidd`, the log keeper or exe helper, `eyelid-log`, `eyelid-notify`,
  `eyelid-init`, the eBPF programs, `install.sh`/`uninstall.sh`, the systemd or OpenRC units);
- the version or commit, kernel version and init system;
- steps to reproduce or a proof of concept, and the impact you observed.

You can expect an acknowledgement within 7 days. Fixes are developed in a private advisory and
released with a credit to the reporter unless you prefer otherwise.

## Scope

In scope, for example:

- privilege escalation or capability leaks in the daemon, the log keeper or the exe helper;
- ways to alter, delete or forge sealed log content without `eyelid-log verify` reporting it, or
  to recover past seal keys from the host;
- crashes, hangs or memory exhaustion triggered by untrusted input (network packets seen by the
  DNS observer, process names and paths, crafted log files read by `eyelid-log` or `eyelid-top`);
- terminal escape or injection through rendered output or notification adapters;
- unsafe defaults in the installer or the service units.

Out of scope: attacks that require root on the monitored host *before* the evidence in question
was sealed is generated (the threat model in ARCHITECTURE.md section 10 explains what sealing
can and cannot protect), and denial of service by a local root user.

## Supported versions

Only the latest commit on `main` receives security fixes until versioned releases exist.

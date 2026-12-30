# Contributing

- Read README.md and AGENTS.md before changing the project.
- Keep shared models and policy code portable across platforms.
- Use synthetic VPN endpoints and credentials in tests. Add a regression
  test for each repaired defect.
- Run `python3 scripts/check_test_hygiene.py` and the platform test command
  from README.md. Report the actual OS, architecture, toolchain and results.
- Review changes to routing, DNS, authentication and service ownership on a
  dedicated test machine. Include the recovery behavior in the test report.
- For changes to dependencies, include version, origin, checksums and
  license information. See docs/license-source-manifest.md.

Submit a focused pull request with reproduction steps, tests and remaining
limitations. Use SECURITY.md for sensitive vulnerability reports.

# AppGuard repository instructions

Use C#, .NET 10 LTS, nullable reference types, and SDK analyzers. Keep Core independent of Windows and UI. Privileged operations belong in the service and its infrastructure. Keep dependencies centrally versioned. Use PowerShell 7 to run ./scripts/build.ps1.

Follow BUILD_PLAN.md in dependency order. Preserve previous restrictions through failed updates. Treat unverified evidence as restricted. Verify AppGuard ownership before removing any WFP object and verify network denial before stopping a process. Use only isolated, authorized lab traffic and fixtures in privileged tests. Do not log application content, credentials or tokens.

Keep phase evidence in TEST_RESULTS.md. Record commands, results and failures. Keep release blocked until every critical gate has been demonstrated.

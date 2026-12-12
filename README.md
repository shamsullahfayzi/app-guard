# AppGuard

AppGuard is a Windows application network-security project. The Host Blocker Preview lets an administrator select executables and apply persistent outbound Windows Firewall rules. The lab service and WFP adapter support separate enforcement research. Phase 14 verification is deferred and production release remains blocked. [Install and use the preview](INSTALLATION.md)

## Build and test

Install the .NET 10 SDK and run in PowerShell 7.

```powershell
./scripts/build.ps1
./scripts/test-wfp-fixture.ps1
```

The fixture smoke tests use local IPv4 and IPv6 loopback without changing Windows filtering policy. See the [WFP lab procedure](docs/security/WFP_LAB.md) for the privileged tests.

See the [architecture](ARCHITECTURE.md), [build gates](BUILD_PLAN.md), [test results](TEST_RESULTS.md) and [release readiness](RELEASE_READINESS.md).

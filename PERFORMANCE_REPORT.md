# Performance report

## Phase 12 lab preview

The performance gate covers the same managed IPv4 TCP fixture approved for Phase 11 and the authenticated read-only desktop preview. The service runs as the installed lab service on the disposable Windows guest with the isolated peer. The desktop runs in the interactive Windows host session with the existing authenticated lab status server. The two measurements use their own Windows logical CPU counts.

Run the standard release build in PowerShell 7, then run `./scripts/test-disposable-bfe-lab.ps1 -PreviewPerformance` in elevated PowerShell 7 and `./scripts/test-desktop-performance.ps1` in the interactive host session. Both runs warm up for 30 seconds, sample every five seconds for a ten-minute idle phase and a ten-minute active phase, then repeat idle sampling in a separate fifteen-minute observation window.

The active service workload requests one managed launch per interval. Each launch requires fresh filter readback, the new enrolled fixture must get explicit socket access denial, and the peer must count the three control payloads. The active desktop workload requests an authenticated status refresh each interval, in addition to the preview's ordinary polling. The measured latencies are managed launch through enrolled probe completion and desktop request through authenticated refresh.

Idle service CPU is process CPU time divided by elapsed time and the target guest's logical CPU count. The target is strictly below 0.5%. Memory uses peak sampled working set in decimal MB against 80 MB for the service and 150 MB for the desktop, including the active and extended phases. Private bytes, handle and thread counts, and process write-transfer bytes are supplemental measurements. The peer logs application payload receipts. Production profiling remains separate, including disk-specific writes, wire-level network overhead, and software-wide policy, detection and termination latency.

The first service run lost both PowerShell Direct sessions after the 565-second idle sample. The peer's private switch attachment was restored. The initial service run is incomplete. The service retry uses short metric reads and explicit peer listener checks. [Initial service log](artifacts/AppGuard-Disposable-BFE-bc37f3f7de934f96b606b2ce09f20f60.txt)

**Phase 12 is closed for the lab preview.**

| Process | Window | Mean CPU | Peak working set | Memory target |
| --- | --- | ---: | ---: | ---: |
| Service | idle | 0.0820% | 32.78 MB | 80 MB |
| Service | active | 0.1784% | 47.98 MB | 80 MB |
| Service | extended-idle | 0.0668% | 41.75 MB | 80 MB |
| Desktop | idle | 0.0869% | 127.29 MB | 150 MB |
| Desktop | active | 0.0667% | 104.51 MB | 150 MB |
| Desktop | extended-idle | 0.0605% | 97.80 MB | 150 MB |

- Managed launch and denied send: samples=120 p50Ms=82.823 p95Ms=118.819 maxMs=195.431.
- Authenticated desktop refresh: samples=120 p50Ms=0.889 p95Ms=3.717 maxMs=5.989.
- The peer recorded exactly 360 control payloads for the 120 active service cases. Owned filters and the temporary service were removed, the peer switch was restored, and the desktop and status server exited.

[Service samples](artifacts/AppGuard-Disposable-BFE-7734d95b0b6843699714224a57ebb46f.txt) · [Desktop samples](artifacts/AppGuard-Desktop-Performance-9777b0cb1c604c1792bf004d250ed75a.txt)

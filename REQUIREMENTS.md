# Requirements

- Start in a restricted state. Conflicting, absent, stale or untrusted evidence never grants network authorization.
- Require an explicit policy and verified application identity. VPN status alone never authorizes. AppGuard does not decide third-party eligibility.
- Verify a committed deny before initiating controlled shutdown. Track enforcement independently from policy decisions and present actual health to the UI.
- Test IPv4 and IPv6, inbound and outbound flows, existing streams and new traffic, and boot and crash conditions.
- Keep WFP mutations transactional and scoped to verified AppGuard ownership.
- Require administrative authorization for enrollment and policy changes. Keep the UI unprivileged.
- Avoid collecting content, tokens, command lines or credentials. Report unsupported shared identities and brokered traffic.
- Record measured results and block release when a critical gate fails or lacks evidence.

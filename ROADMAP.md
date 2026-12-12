# Roadmap

- Phases 0–2 completed locally. Architecture and threat modeling, the build foundation, and the deterministic policy evaluator are in place.
- Phase 3 has a restricted-only WFP adapter, native layout checks, and a TCP and UDP lab fixture. An isolated Windows VM with administrator access and a dual-stack peer is required for the packet gate.
- Phases 4–14 depend on that gate. See the [build plan](BUILD_PLAN.md).

Initial enrollment targets dedicated executables under administrator-managed paths. Claude Desktop, Claude Code CLI, dedicated browser binaries and IDE integrations require individual identity and traffic-attribution evidence before being supported. Shared runtimes and brokers are separate research items.

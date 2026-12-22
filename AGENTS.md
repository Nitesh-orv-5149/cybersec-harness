# Project Context

CyberSec Harness is an educational cybersecurity research and defensive security testing project.

The current testing environment is a locally hosted OWASP Juice Shop instance, an intentionally vulnerable application designed for cybersecurity education.

## Development Guidelines

- Treat the dashboard, backend, and testing environment as separate components.
- Preserve the explicitly defined testing scope.
- Restrict supported security checks to authorized, isolated lab environments.
- Prioritize non-destructive checks, defensive analysis, and remediation recommendations.
- Diagnose connectivity, routing, configuration, and application errors independently of security-testing functionality.
- Use mock responses and deterministic test fixtures to verify agent orchestration.
- Do not report successful execution unless it has been verified.
- When a requested operation cannot be performed, identify the specific limitation and continue implementing unaffected components.

## Verification

Test backend connectivity, scope validation, request handling, progress reporting, and findings presentation independently.
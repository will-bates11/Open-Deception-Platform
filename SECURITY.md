# Security Policy

## Supported Versions

We actively maintain security updates for the following versions:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**, or go straight to the [private report form](https://github.com/will-bates11/Open-Deception-Platform/security/advisories/new). The report is visible only to you and the maintainers.

Include the affected version or commit, the component (API, dashboard, or a specific honeypot), steps to reproduce, and the impact you expect. You can expect an acknowledgement within 7 days, and you will be kept informed while a fix is prepared and credited in the advisory unless you prefer otherwise.

Please do **NOT** create public GitHub issues for security vulnerabilities.

## Security Best Practices

### Deployment

1. **Network Isolation**: Deploy honeypots in isolated network segments
2. **Access Control**: Implement strict access controls for the management API
3. **Authentication**: Always use proper authentication in production (see Configuration below)
4. **HTTPS**: Use HTTPS for all API communications in production
5. **Monitoring**: Enable comprehensive logging and monitoring
6. **Updates**: Keep all dependencies up to date

### Configuration

1. **Authentication**:
   - JWT authentication is enabled by default; all management endpoints require a valid token
   - No default credentials exist. Run `make setup` to generate a random JWT secret and initial admin, viewer, and Grafana passwords in `.env`
   - Without configured values the API generates a signing key (`data/jwt_secret`) and initial passwords (`data/initial_credentials.txt`) outside production, and refuses to start in production
   - Use strong, unique secrets for JWT signing in all environments
   - Rotate credentials regularly

2. **CORS Configuration**:
   - The default CORS settings allow specific origins
   - In production, configure only necessary origins
   - Never use wildcard (`*`) in production

3. **Port Selection**:
   - Use high ports (> 1024) to avoid requiring root privileges
   - Do not expose honeypots on sensitive ports (e.g., 22, 80, 443) without proper isolation

4. **Database Security**:
   - Use strong database credentials
   - Enable database encryption at rest
   - Regularly backup databases
   - Implement proper access controls

### API Security

#### Role permissions

| Capability | Admin | Viewer |
| --- | --- | --- |
| View assets and asset status | Yes | Yes |
| Deploy, remove, or reconfigure assets | Yes | No |
| View plugins | Yes | Yes |
| Enable or disable plugins | Yes | No |
| View alerts and alert streams | Yes | Yes |
| View source and session analytics | Yes | Yes |
| View captured usernames and plaintext passwords | Yes | No |
| Log out the current session | Yes | Yes |
| Create accounts, reset passwords, activate and deactivate accounts | Yes | No |
| Change own password | Yes | Yes |

Authenticated users without a recognized role receive `403 Forbidden` for role-protected operations. Administrative successes and authorization denials are written to the application audit log.

1. **Rate Limiting**:
   - Management request routes use explicit rate limits
   - Streaming connections require separate proxy-level connection and duration controls

2. **Input Validation**:
   - All user inputs are validated using Pydantic models
   - Additional validation may be required for specific use cases

3. **Error Handling**:
   - Avoid leaking sensitive information in error messages
   - Log detailed errors server-side

### Honeypot Security

1. **Isolation**:
   - Run honeypots in containerized environments
   - Use separate network segments for honeypots
   - Implement proper firewall rules

2. **Data Handling**:
   - Sanitize all captured data before processing
   - Be careful with captured files and executables
   - Implement size limits on captured data

3. **Resource Limits**:
   - Configure appropriate resource limits (CPU, memory, connections)
   - Implement timeouts for all operations
   - Monitor resource usage

### Dependencies

Production and development Python environments are resolved into hashed lockfiles. The dashboard uses the committed npm lockfile. CI enforces the following policy:

- `pip-audit --strict` must report no known vulnerability in the production Python lock or in the development lock.
- `npm audit --omit=dev --audit-level=high` must report no high or critical runtime vulnerability, and `npm audit --audit-level=high` none in the development packages.
- Regenerate `dashboard/package-lock.json` with npm 12 (`npx npm@12 install`), which needs Node.js 22.22.2 or newer, 24.15.0 or newer, or 26. npm 10, which ships with Node.js 22, stops with `Cannot read properties of null (reading 'edgesOut')` while resolving the optional peer dependencies of vitest. Installing from the committed lockfile with `npm ci` works on both.
- The dashboard production build must complete from `npm ci`.
- Changes to Python dependency declarations must regenerate `requirements.lock` and `dev-requirements.lock` with Python 3.15, the version the container images run, and `pip-compile --generate-hashes`.

Lower-severity npm findings are reviewed during dependency updates. Any accepted finding must be documented here with its advisory identifier, affected scope, compensating controls, and review date. There are currently no accepted residual findings.

## Security Features

### Current Protections

1. **JWT Authentication**: HS256-signed tokens with configurable expiry; admin and viewer roles
2. **Rate Limiting**: slowapi limits on management request routes, with streaming controls delegated to the proxy
3. **Type Safety**: Pydantic models validate all request inputs with pattern matching and length constraints
4. **Exception Handling**: Structured error responses that avoid leaking internal details
5. **Logging**: Optional structured JSON application logs plus explicit authentication, authorization, and administrative audit records
6. **Metrics**: Prometheus metrics for request counts, error rates, and honeypot event volumes
7. **Brute Force Detection**: Automatic detection and alerting for credential-stuffing patterns

### Planned Enhancements

1. Enhanced RBAC (Role-Based Access Control) with fine-grained permissions
2. API-level security headers in addition to the dashboard nginx headers
3. Durable, queryable audit-log storage
4. Advanced input sanitization pipeline
5. mTLS support for inter-service communication

## Compliance

Organizations using this platform should consider:

1. Data retention policies for captured honeypot data
2. Privacy regulations (GDPR, CCPA, etc.)
3. Incident response procedures
4. Regular security audits
5. Penetration testing

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CIS Controls](https://www.cisecurity.org/controls/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## Contact

For security concerns, use the [private report form](https://github.com/will-bates11/Open-Deception-Platform/security/advisories/new) described under [Reporting a Vulnerability](#reporting-a-vulnerability).

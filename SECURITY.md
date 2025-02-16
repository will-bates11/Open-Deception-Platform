# Security Policy

## Supported Versions

We actively maintain security updates for the following versions:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability within the Open Deception Platform, please send an email to the repository maintainers. All security vulnerabilities will be promptly addressed.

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
   - The default configuration allows unauthenticated access for development
   - In production, implement proper JWT authentication
   - Use strong, unique secrets for JWT signing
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

1. **Rate Limiting**:
   - Implement rate limiting on all API endpoints
   - Configure appropriate thresholds for your deployment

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

We regularly check for security vulnerabilities in dependencies:

- FastAPI >= 0.109.1 (addresses ReDoS vulnerability)
- Twisted >= 22.4.0 (addresses SSH handshake and HTTP request parsing vulnerabilities)
- All dependencies are kept up to date with security patches

Run `pip list --outdated` regularly to check for updates.

## Security Features

### Current Protections

1. **Type Safety**: Using Pydantic for input validation
2. **Exception Handling**: Comprehensive error handling throughout the codebase
3. **Logging**: Detailed logging for security events
4. **Metrics**: Prometheus metrics for monitoring

### Planned Enhancements

1. Proper JWT authentication implementation
2. Rate limiting middleware
3. Advanced input sanitization
4. Enhanced RBAC (Role-Based Access Control)
5. Security headers middleware
6. Audit logging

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

For security concerns, please contact the repository maintainers directly.

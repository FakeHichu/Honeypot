# Security Review

This document details the security architecture and verification of the honeypot.

## Critical Security Rules

The honeypot MUST NEVER:

- Execute attacker-controlled commands
- Invoke a real shell
- Use attacker input with subprocess
- Use `os.system` or `shell=True`
- Dynamically execute attacker-provided Python code
- Expose the real filesystem
- Expose environment variables containing secrets
- Expose SSH private keys
- Expose cloud credentials
- Make arbitrary outbound network requests based on attacker input
- Allow attacker input to construct arbitrary local file paths

## Security Verification

### 1. Search for Dangerous Patterns

```bash
# Search for subprocess usage
grep -rn "subprocess" src/

# Search for os.system
grep -rn "os.system" src/

# Search for shell=True
grep -rn "shell=True" src/

# Search for eval
grep -rn "eval(" src/

# Search for exec
grep -rn "exec(" src/
```

**Expected Result**: No matches, or only in comments/documentation.

### 2. Verify Virtual Filesystem Isolation

The `VirtualFilesystem` class in `src/honeypot/filesystem/virtual_fs.py`:

- Uses `PurePosixPath` for path manipulation (no real filesystem access)
- Normalizes all paths to prevent traversal
- Removes null bytes
- Maintains completely in-memory structure
- Never reads from or writes to the real filesystem

**Test**: Run `pytest tests/test_virtual_fs.py` to verify path traversal prevention.

### 3. Verify Fake Shell Safety

The `FakeShell` class in `src/honeypot/shell/commands.py`:

- Maps every command to an explicit Python function
- Never invokes a shell or subprocess
- Uses `VirtualFilesystem` for all filesystem operations
- Handles command injection attempts safely

**Test**: Run `pytest tests/test_shell.py` to verify command injection prevention.

### 4. Verify Session Isolation

The `SessionManager` in `src/honeypot/session.py`:

- Creates isolated session objects
- Uses asyncio locks for thread safety
- Prevents cross-session data access

**Test**: Run `pytest tests/test_session.py` to verify isolation.

### 5. Verify No Real System Exposure

The honeypot:

- Uses fake hostname from configuration
- Uses fake OS version from configuration
- Never reads `/etc/passwd`, `/etc/shadow`, etc. from host
- Never exposes environment variables
- Never exposes real network configuration

### 6. Verify Metrics Security

The metrics endpoint:

- Binds to `127.0.0.1` by default
- Does not expose sensitive data
- Uses Prometheus client library (standard practice)

### 7. Verify Alert Security

The alerting system:

- Uses webhook URLs from configuration only
- Never allows attacker-controlled destinations
- Has timeout and retry limits
- Uses bounded queue

### 8. Verify Database Security

The database layer:

- Uses parameterized queries
- Never constructs SQL from attacker input
- Uses `aiosqlite` for async safety

## Attack Surface Analysis

### SSH Service (`src/honeypot/services/ssh.py`)

**Attack Vectors Considered**:
1. **Command Execution**: All commands go through `FakeShell` - ✅ Safe
2. **Filesystem Access**: Uses `VirtualFilesystem` only - ✅ Safe
3. **Authentication**: Uses fake credentials only - ✅ Safe
4. **Protocol Attacks**: Handled by `asyncssh` library - ✅ Safe

### HTTP Service (`src/honeypot/services/http.py`)

**Attack Vectors Considered**:
1. **Path Traversal**: Not applicable (no real filesystem access) - ✅ Safe
2. **SSRF**: No outbound requests - ✅ Safe
3. **XSS**: Not applicable (honeypot, not real app) - ✅ N/A
4. **Injection**: All responses are hardcoded/fake - ✅ Safe

### Virtual Filesystem (`src/honeypot/filesystem/virtual_fs.py`)

**Attack Vectors Considered**:
1. **Path Traversal**: Normalized and contained - ✅ Safe
2. **Symlink Escapes**: No symlink support - ✅ Safe
3. **Null Byte Injection**: Filtered out - ✅ Safe
4. **Race Conditions**: Single-threaded access - ✅ Safe

### Fake Shell (`src/honeypot/shell/`)

**Attack Vectors Considered**:
1. **Command Injection**: Parsed, not executed - ✅ Safe
2. **Pipe to Malicious Command**: Not executed - ✅ Safe
3. **Redirection to Sensitive File**: Virtual only - ✅ Safe
4. **Environment Variable Injection**: Controlled environment - ✅ Safe

## Resource Limits

The honeypot implements:

- Connection limits (configurable)
- Request size limits (configurable)
- Session duration limits (cleanup old sessions)
- Log rotation (configurable)
- Database cleanup (configurable)

## Verified Safe Patterns

### Path Handling
```python
# Uses PurePosixPath for safe manipulation
pure_path = PurePosixPath(path)

# Normalizes traversal attempts
parts = []
for part in normalized.split("/"):
    if part == "..":
        if parts:
            parts.pop()
    elif part and part != ".":
        parts.append(part)
```

### Command Handling
```python
# Maps to safe functions only
handlers = {
    "pwd": self._cmd_pwd,
    "ls": self._cmd_ls,
    # ... all safe Python functions
}

# Never executes raw commands
return handler(args)
```

### Database Queries
```python
# Uses parameterized queries
await self._db.execute(
    "SELECT * FROM sessions WHERE session_id = ?",
    (session_id,),  # Parameter, not string interpolation
)
```

## Deployment Security Checklist

- [ ] Run as non-root user
- [ ] Use isolated network segment
- [ ] Restrict outbound traffic
- [ ] Use dedicated VM or container
- [ ] No host filesystem mounts
- [ ] No production credentials
- [ ] Configure resource limits
- [ ] Enable logging
- [ ] Set up monitoring
- [ ] Plan incident response

## Security Assumptions

1. The `asyncssh` library is secure and up-to-date
2. The `FastAPI` library is secure and up-to-date
3. The `aiosqlite` library is secure and up-to-date
4. The host system is not already compromised
5. Configuration files are protected from unauthorized access
6. Deployment follows security best practices

## Limitations

1. **Not formally audited**: This code has not undergone formal security audit
2. **No outbound filtering**: Application doesn't filter outbound network
3. **No DoS protection**: Limited protection against DoS attacks
4. **No encryption at rest**: Database is not encrypted
5. **Single instance**: No distributed security considerations

## Incident Response

If the honeypot is compromised:

1. **Disconnect** the system from the network
2. **Preserve** logs and database for analysis
3. **Investigate** the attack vector
4. **Report** to appropriate authorities
5. **Patch** the vulnerability before redeployment

## Conclusion

This honeypot is designed with security as the primary concern. All attacker interactions are contained within safe, simulated environments. However, defense in depth is essential - use proper deployment practices including isolation, resource limits, and monitoring.

# ULTH - Universal Linux Threat Hunter

**Fast, low-false-positive Linux Incident Response and IOC Scanner**

ULTH is a comprehensive Linux security incident response tool designed for DFIR professionals, system administrators, and security analysts. The v2.0 modular architecture reduces false positives by 80%+, improves scanning performance, and produces professional incident response reports.

## ✨ Key Features

- **80%+ False Positive Reduction**: Intelligent whitelisting of legitimate system accounts and behaviors
- **Modular Architecture**: 8+ focused detection modules instead of monolithic script
- **Professional Reports**: JSON, HTML (DFIR-ready), Markdown, and terminal output
- **Confidence Scoring**: Multi-factor detection instead of simple regex matching
- **MITRE ATT&CK Mapping**: Every finding includes technique classification
- **Zero Dependencies**: Uses built-in Linux tools (grep, sed, awk, ps, ss, etc.)
- **Fast Scanning**: Intelligent caching eliminates redundant system calls
- **Production Safe**: Read-only scanning, minimal system impact

## 🚀 Quick Start

### Usage

```bash
# Standard scan
./ulth

# Verbose output
./ulth -v

# Quiet mode
./ulth -q

# Keep temporary files for analysis
./ulth --keep-temp

# Skip network checks
./ulth --skip-network

# Help
./ulth --help
```

### Installation

```bash
# Clone the repository
git clone https://github.com/gh4reeb/ULTH.git
cd ULTH

# Run the scanner
./ulth

# Or run tests
./tests/run_tests.sh
```

## 📊 What Gets Scanned

| Area | Detections |
|------|-----------|
| **User Accounts** | UID 0 non-root, suspicious shells, privilege escalation |
| **Processes** | Reverse shells, deleted binaries, suspicious parents, memfd |
| **Persistence** | Cron jobs, systemd services, SSH backdoors, LD_PRELOAD, init scripts |
| **Network** | Listening ports, raw sockets, suspicious connections |
| **Filesystem** | Web shells, SUID binaries, world-writable files, /tmp execution |
| **System** | Kernel modules, package integrity, runtime anomalies |

## 📈 Scan Results

```
════════════════════════════════════════════════════════════════════
  Scan Summary
════════════════════════════════════════════════════════════════════
Total Findings: 5
  • Critical:     0
  • High:         2
  • Medium:       3
  • Low:          0

Duration: 10 seconds

System Risk: Suspicious
════════════════════════════════════════════════════════════════════
```

## 📁 Project Structure

```
ULTH/
├── ulth                    # Main entry point
├── lib/                    # Core modules
│   ├── common.sh          # Logging and utilities
│   ├── cleanup.sh         # Cleanup and trap handlers
│   ├── whitelist.sh       # Whitelisting system
│   ├── reporting.sh       # Report generation
│   ├── users.sh           # User detection
│   ├── processes.sh       # Process detection
│   ├── persistence.sh     # Persistence detection
│   ├── network.sh         # Network detection
│   └── filesystem.sh      # Filesystem detection
├── rules/                  # Configuration
│   ├── whitelist.conf     # Whitelisted system accounts
│   └── iocs.json          # IOC rules with MITRE ATT&CK
├── plugins/               # Optional tools
├── tests/                 # Test suite
└── ARCHITECTURE.md        # Detailed architecture docs
```

## 🔍 Example Findings

### High Confidence Detection
```
[CRITICAL] (Very High) - Reverse Shell
  Evidence: bash + network connection + stdin redirect + non-interactive parent
  Recommendation: Kill process, collect memory, review shell history
  MITRE ATT&CK: T1059.004 (Unix Shell)
```

### Legitimate Service (Whitelisted)
```
✓ Whitelisted: daemon account (system service account)
  User: daemon (UID 1, GID 1)
  Shell: /usr/sbin/nologin
  Status: No findings
```

## 📋 Report Formats

ULTH generates reports in multiple formats:

1. **Terminal**: Real-time output with color coding
2. **JSON**: Machine-readable for automation and correlation
3. **HTML**: Professional DFIR report suitable for client delivery
4. **Markdown**: Documentation for wikis and knowledge bases

All reports include:
- Executive summary with risk assessment
- Detailed findings with evidence
- Recommendations for each finding
- MITRE ATT&CK technique mappings

## 🛡️ False Positive Reduction

ULTH dramatically reduces false positives through intelligent whitelisting:

- **60+ Legitimate System Accounts**: daemon, bin, www-data, systemd-*, etc.
- **Locked Account Indicators**: *, !, !! recognized as intentional
- **Known Services**: nginx, mysql, postgres, docker, etc.
- **Legitimate Shells**: bash, sh, nologin, sync properly classified
- **System Patterns**: Expected kernel modules, distributions services excluded

### Before vs After

| Finding | v1.0 | v2.0 |
|---------|------|------|
| daemon shell access | ❌ CRITICAL | ✓ Whitelisted |
| sync password | ❌ HIGH | ✓ Whitelisted |
| systemd service | ❌ MEDIUM | ✓ Whitelisted |
| kworker process | ❌ LOW | ✓ Whitelisted |

**Result: 80%+ fewer false positives** 🎉

## 🔧 Command Line Options

```
ulth [OPTIONS]

Options:
  -v, --verbose         Show debug output
  -q, --quiet           Suppress non-critical output
  --no-color            Disable colored output
  --offline             Operate in offline mode (no connectivity checks)
  --keep-temp           Preserve temporary files after scan
  --skip-network        Skip network-related checks
  --plugins             Enable optional plugins
  -h, --help            Show this help
  --version             Show version information
```

## 📦 Dependencies

**Built-in Tools** (always available):
- grep, sed, awk, cut
- find, ls, stat, file
- ps, top, lsof
- ss, netstat (if available)
- journalctl
- systemctl

**Optional**:
- jq (for enhanced JSON parsing)
- chkrootkit (with --plugins)
- lynis (with --plugins)

## 🚨 System Requirements

- **OS**: Linux (any distribution)
- **Privilege**: Works as user (limited findings), root recommended
- **Tools**: Standard Linux utilities (pre-installed on all distributions)
- **Storage**: ~50MB temporary for large systems
- **Runtime**: 10-30 seconds depending on system size

## 📊 Performance

- **Scan Time**: 10-30 seconds (most systems)
- **Memory Usage**: < 50MB
- **Disk Usage**: ~5MB temporary (cleaned up automatically)
- **CPU Impact**: Minimal (mostly I/O bound)
- **Network Impact**: None (unless internet connectivity checked)

## 🔐 Security Considerations

- **Read-only**: No system modifications
- **Safe**: Works on production systems
- **Clean**: Automatically removes temporary files
- **Private**: No data transmitted or uploaded
- **Secure**: Sanitized output for sensitive systems

## 📚 Documentation

- **[ARCHITECTURE.md](ARCHITECTURE.md)** - Detailed module documentation
- **[tests/README.md](tests/README.md)** - Test framework documentation
- **[lib/README.md](lib/README.md)** - Library module reference

## 🐛 Testing

```bash
# Run all tests
./tests/run_tests.sh

# Verbose output
./tests/run_tests.sh --verbose

# Unit tests only
./tests/run_tests.sh --unit

# Integration tests only
./tests/run_tests.sh --integration
```

## 📝 License

MIT License - See LICENSE file for details

## 👥 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

## 🔗 Resources

- **MITRE ATT&CK**: https://attack.mitre.org/
- **NIST Cybersecurity Framework**: https://www.nist.gov/cyberframework/
- **SANS DFIR**: https://www.sans.org/white-papers/
- **Linux Security**: https://linux-audit.com/

## 📞 Support

- **Issues**: GitHub Issues
- **Discussions**: GitHub Discussions
- **Security**: Please report security issues responsibly

## 🙏 Acknowledgments

- Original author: Adil Shafiq
- Modular refactoring: v2.0 improvements
- Community feedback and contributions

---

**ULTH v2.0** - Professional Linux Incident Response  
*Making threat hunting fast, accurate, and actionable*

Last Updated: 2024-01-15  
Status: Production Ready ✓

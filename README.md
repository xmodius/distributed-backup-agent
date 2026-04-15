# Distributed Backup Agent

Lab deployment script for a decentralized backup system.

## Usage

```bash
python distributed_backup.py --subnet 192.168.1.0/24
python distributed_backup.py --subnet 10.0.0.0/24 --dry-run
python distributed_backup.py --subnet 192.168.1.0/24 --max-deploys 20
```

## Arguments

| Argument | Default | Description |
|----------|---------|-------------|
| `--subnet` | 192.168.1.0/24 | Subnet to scan in CIDR notation |
| `--max-deploys` | 50 | Stop after N successful deploys |
| `--dry-run` | False | Scan and check markers only, no copy/execute |
| `--timeout` | 300 | Max runtime in seconds |
| `--marker-path` | /etc/lab_marker | Path to marker file on remote hosts |
| `--marker-expected` | ACTIVE | Expected marker content |
| `--key-path` | ~/.ssh/lab_key | Path to SSH private key |
| `--remote-dir` | /tmp | Remote destination directory |

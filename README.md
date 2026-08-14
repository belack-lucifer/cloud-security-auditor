# Cloud Security Auditor

A lightweight read-only AWS security auditing tool built with Python and Boto3.

Cloud Security Auditor checks AWS resources for common security configuration issues and generates structured security findings.

## Features

- Read-only AWS security auditing
- S3 public access configuration checks
- IAM security checks
- Security finding generation
- Severity classification
- JSON output
- AWS SDK integration
- Docker support
- Automated testing

## Security Checks

The current version includes checks for:

- S3 Public Access Block configuration
- IAM security configuration
- AWS resource access visibility

## Architecture

```text
AWS Account
    |
    v
AWS SDK / Boto3
    |
    v
Security Checks
    |
    v
Finding Engine
    |
    v
Security Report
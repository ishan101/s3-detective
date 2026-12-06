# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Please do not open a public issue for security-sensitive reports. Use GitHub's
private vulnerability reporting / Security Advisories for this repository:

<https://github.com/ishan101/s3-detective/security/advisories/new>

Include the affected version, a description of the issue, reproduction steps,
and the potential impact. You can expect an initial acknowledgement, followed
by a fix or mitigation plan when the report is validated.

## Scope and security model

- s3-detective is a **read-only** metadata inspection tool. It calls only
  ListBuckets, GetBucketLocation, ListObjectsV2, ListObjectVersions,
  ListMultipartUploads, ListParts, GetBucketLifecycleConfiguration,
  GetPublicAccessBlock, and GetBucketPolicyStatus.
- A runtime allowlist in `s3detective/scanner.py` refuses any other operation.
- It does not download object bodies and does not modify buckets, objects,
  policies, ACLs, lifecycle rules, or multipart uploads.
- It reads credentials through the standard boto3 credential chain. It does
  not store, print, or transmit credentials.
- Reports may contain bucket names, regions, object counts, byte totals, and
  error messages. Treat generated reports as potentially sensitive and do not
  commit them.
- Demo mode is fully synthetic and does not contact AWS.

## Known limitations

Public-access-block and bucket-policy-status values are configuration signals,
not proof that a bucket is private. Missing permissions are reported as
unknown. This release has not been validated against a live AWS account.

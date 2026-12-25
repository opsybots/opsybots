# quantum-scanner

Reads an AWS account's cryptographic configuration (TLS security policies, VPN and database key exchange, KMS key specs, ACM certificates) through read-only describe and list calls, and reports where a post-quantum option is available but not enabled. It writes findings and a per-region inventory to S3 and changes nothing in the account.

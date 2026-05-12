# Incident Response After Suspected Infostealer Activity

Removal alone is not enough. Infostealers may have already copied browser cookies, passwords, wallet material, API tokens, or cloud sessions before detection.

## Immediate steps

1. Disconnect the endpoint from the network if active compromise is suspected.
2. Preserve StealerShield reports and relevant Windows/Sysmon/Defender logs.
3. Run Microsoft Defender full scan and consider Microsoft Defender Offline scan.
4. Identify suspicious process, file, persistence, and credential-store events in the StealerShield timeline.
5. Quarantine only clearly suspicious files from the event list; do not quarantine Microsoft-signed or system files without deeper validation.

## Credential and session containment

1. From a clean device, reset important passwords, starting with email, identity provider, banking, password manager, and remote access accounts.
2. Revoke browser sessions and saved sessions.
3. Revoke cloud sessions in Microsoft 365, Google Workspace, GitHub, AWS, Azure, and other identity providers.
4. Rotate API keys, OAuth tokens, SSH keys, and application secrets.
5. Move crypto wallet funds if wallet compromise is suspected.
6. Review banking, email forwarding rules, inbox access, MFA methods, and identity-provider sign-in logs.

## Recovery

Reimage high-risk systems when credential theft is confirmed or when persistence/root cause is uncertain. Re-enable Defender, ASR, SmartScreen, UAC, standard-user operation, and application control before returning the host to production.

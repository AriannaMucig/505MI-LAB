# Concise Incident Report - "Easy as 123"

The investigation of the network traffic captured between February 28, 2026 (19:55:06 UTC) and March 1, 2026 (00:16:30 UTC) provides strong evidence of a Windows workstation compromise consistent with NetSupport Manager RAT activity. 

Following SIEM signature alerts, traffic analysis confirmed a single long-lived TCP connection from the affected internal host to `45.131.214.85` over port `443` carrying plaintext HTTP Command and Control (C2) communications.

Observed behavior indicates an initial handshake/registration phase followed by automated, periodic HTTP `POST` beaconing (`NetSupport Manager/1.3` to `/fakeurl.htm`) at 60-second intervals over approximately 4 hours and 21 minutes. No active file downloads, interactive operator sessions, or large-scale data exfiltration were confirmed within the captured C2 payloads.


### Affected Workstation

| Parameter | Value |
| --- | --- |
| IP address | `10.2.28.88` |
| MAC address | `00:19:d1:b2:4d:ad` |
| Hostname | `DESKTOP-TEYQ2NR` |
| FQDN / Domain | `DESKTOP-TEYQ2NR.easyas123.tech` (`easyas123.tech` / `EASYAS123`) |
| Associated user account | `brolf` (`brolf/EASYAS123.TECH`) |
| User full name | Becka Rolf


The host and account were identified by correlating Zeek `known_hosts.log`, `conn.log`, `dhcp.log`, and `kerberos.log` records with raw DCE/RPC `SAMR` `QueryUserInfo` traffic (`10.2.28.2`, `EASYAS123-DC`) inspected via `tshark`.

### Incident Reconstruction

| Time (UTC) | Event | Inferred ATT&CK Tactic |
| --- | --- | --- |
| 2026-02-28 19:55:51 | Initiation of persistent TCP connection `CKmwAm1Al449VADos3` from `10.2.28.88:51912` to `45.131.214.85:443`; initial `POST` handshake/registration requests to `/fakeurl.htm` (`User-Agent: NetSupport Manager/1.3`) | Command and Control |
| 2026-02-28 19:55:52 | Completion of initial registration/handshake exchanges (transactions 1–4, varying payload sizes: 22, 244, 76, 77 bytes; responses: 69, 153 bytes) | Command and Control |
| 2026-02-28 19:56:52 – 2026-03-01  | Transition to 60-second periodic HTTP `POST` keep-alive beaconing (260 of 264 requests carry an identical 36-byte `text/plain` payload; total connection duration 15,637.36s, `orig_bytes`: 61,523, `resp_bytes`: 532) | Command and Control


### Infection-Related Infrastructure and Indicators of Compromise (IoCs)

Malicious C2 Endpoint: `45.131.214.85:443` 

Observed Payload Hashes (MD5, `text/plain` in `files.log`):
* `d1f800d92f9783c66efbc5c6d36085bd` (36 bytes, 260 occurrences — recurring beacon)
* `eb025903f39be905dfb57ffccccdeeac` (244 bytes, 1 occurrence)
* `717dcf50b9ec9f3e6216a8fb34f17916` (153 bytes, 1 occurrence)
* `599e91bb46015034dd33d1e71fdd2f80` (77 bytes, 1 occurrence)
* `8739a21417617715a1f1f637cceac0ca` (76 bytes, 1 occurrence)
* `d802fdd3da6e63f03a3e1994fffcb161` (69 bytes, 1 occurrence)
* `03bcd457b3b96337094e98626168f120` (22 bytes, 1 occurrence)

## Considerations, Conclusions, and Limitations

The network evidence strongly supports that `DESKTOP-TEYQ2NR` (`10.2.28.88`, used by Becka Rolf) maintained an active NetSupport Manager RAT C2 channel to `45.131.214.85:443` throughout the capture window. 

However, the available PCAP and Zeek telemetry do not establish:

* Initial access vector, delivery mechanism, or execution chain prior to `19:55:51 UTC`.
* Local persistence mechanisms, installed binaries, or privilege/lateral-movement impact on `EASYAS123` / `EASYAS123-DC`.
* Whether the variable-length payloads (22–244 bytes) contained encoded commands or host metadata.

Unencrypted HTTP over port `443` enabled direct inspection of URIs, User-Agent strings, and payload hashes—visibility that would be substantially reduced under full TLS encryption. Attribution was also aided by the isolated nature of the capture, where 845 of 848 connections originated from a single workstation. Endpoint forensics (EDR logs, autoruns, scheduled tasks, process trees) and domain controller audit logs are required for complete containment and remediation.

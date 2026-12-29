# Incident Response with Zeek: Traffic Analysis Exercise "Easy as 123"

This report documents the taffic analysis exercise "Easy as 123"

## 1. Background

>As an analyst at a Security Operations Center (SOC), you review the Security Information and Event Management (SIEM) system and identify multiple signature alerts indicating **NetSupport Manager RAT** activity originating from an internal host communicating with `45.131.214.85` over TCP port `443`. The suspicious activity began on `2026-02-28` at `19:55 UTC`.

A packet capture (`2026-02-28-traffic-analysis-exercise.pcap`) of the traffic from the internal network segment was retrieved for investigation.

The following network environment parameters are provided:

| Parameter | Value |
| --- | --- |
| LAN segment range | `10.2.28.0/24` (`10.2.28.0` – `10.2.28.255`) |
| Domain | `easyas123.tech` |
| AD environment name | `EASYAS123` |
| AD domain controller | `10.2.28.2` (`EASYAS123-DC`) |
| LAN segment gateway | `10.2.28.1` |
| Broadcast address | `10.2.28.255`|

## 2. Setup

The analysis was performed using Zeek running inside a containerized environment (`zeek`, `tshark`, `suricata`).

Start the containers and open a shell in the `zeek` container:

```bash
$ docker compose up -d
$ docker compose exec zeek bash

```

Create a dedicated output directory and generate the Zeek logs from the PCAP:

```bash
$ mkdir -p /out/easy-as-123
$ cd /out/easy-as-123
$ zeek -C -r /pcaps/easy-as-123.pcap local
$ ls -lh *.log

```

* `-C`: disables checksum validation.
* `-r`: reads previously captured traffic from the PCAP file.
* `local`: loads the local Zeek policy to enable additional protocol analysis.

```bash
-rw-r--r-- 1 root root 1.1K Dec 22 16:15 capture_loss.log
-rw-r--r-- 1 root root 106K Dec 22 16:16 conn.log
-rw-r--r-- 1 root root  29K Dec 22 16:15 dce_rpc.log
-rw-r--r-- 1 root root  734 Dec 22 16:15 dhcp.log
-rw-r--r-- 1 root root 117K Dec 22 16:15 dns.log
-rw-r--r-- 1 root root  93K Dec 22 16:15 files.log
-rw-r--r-- 1 root root  74K Dec 22 16:16 http.log
-rw-r--r-- 1 root root  23K Dec 22 16:15 kerberos.log
-rw-r--r-- 1 root root  230 Dec 22 16:15 known_hosts.log
-rw-r--r-- 1 root root 1.1K Dec 22 16:15 known_services.log
-rw-r--r-- 1 root root 6.6K Dec 22 16:15 ldap.log
-rw-r--r-- 1 root root  13K Dec 22 16:15 ldap_search.log
-rw-r--r-- 1 root root  39K Dec 22 16:15 loaded_scripts.log
-rw-r--r-- 1 root root 8.7K Dec 22 16:15 notice.log
-rw-r--r-- 1 root root 6.2K Dec 22 16:15 ocsp.log
-rw-r--r-- 1 root root  278 Dec 22 16:15 packet_filter.log
-rw-r--r-- 1 root root 1.7K Dec 22 16:15 quic.log
-rw-r--r-- 1 root root 4.6K Dec 22 16:15 smb_files.log
-rw-r--r-- 1 root root 3.3K Dec 22 16:15 smb_mapping.log
-rw-r--r-- 1 root root 1.1K Dec 22 16:15 software.log
-rw-r--r-- 1 root root  35K Dec 22 16:15 ssl.log
-rw-r--r-- 1 root root 5.4K Dec 22 16:15 stats.log
-rw-r--r-- 1 root root 2.2K Dec 22 16:15 weird.log
-rw-r--r-- 1 root root 9.3K Dec 22 16:15 x509.log

```

Zeek generated 24 log files covering connection metadata (`conn.log`), application-layer protocols (`dns.log`, `http.log`, `ssl.log`, `quic.log`), host/user identification (`dhcp.log`, `kerberos.log`, `ldap.log`, `ldap_search.log`), Windows file/RPC activity (`smb_files.log`, `smb_mapping.log`, `dce_rpc.log`), and file hashing (`files.log`). This confirms a Windows Active Directory environment consistent with the background information.


## 3. Initial Inspection

To establish a baseline of the capture, it is examined the total number of connections, timeframe, identified services, and originating IP addresses.

### Capture Duration and Number of Records

```bash
$ zeek-cut uid < conn.log | wc -l
848

$ zeek-cut -d ts < conn.log | sort | head -n 1
2026-02-28T19:55:06+0000

$ zeek-cut -d ts < conn.log | sort | tail -n 1
2026-03-01T00:16:30+0000

```
Zeek recorded 848 connections spanning from `2026-02-28T19:55:06+0000` to `2026-03-01T00:16:30+0000`, representing an interval of approximately 4 hours, 21 minutes, and 24 seconds.

### Types of Network Activity and Originators

```bash
$ zeek-cut service < conn.log | sort | uniq -c | sort -rn
    365 dns
    152 ssl
    104 -
     47 dce_rpc
     34 krb,gssapi,dce_rpc
     32 krb,gssapi,ldap_tcp
     29 ldap_tcp,krb,gssapi
     24 ldap_udp
     19 http
     19 gssapi,smb,krb
      8 quic,ssl
      8 krb_tcp
      5 gssapi,smb,krb,dce_rpc
      2 dhcp

$ zeek-cut id.orig_h < conn.log | sort | uniq -c | sort -rn
    845 10.2.28.88
      2 10.2.28.2
      1 0.0.0.0

```
As expected in a Windows AD environment, DNS (`365`) and SSL/TLS (`152`) dominate the traffic, alongside substantial Active Directory traffic (DCE/RPC, Kerberos, LDAP, and SMB).

845 out of 848 connections originate from `10.2.28.88`, while `10.2.28.2` (the Domain Controller) originates only 2 connections and `0.0.0.0` originates 1 (associated with initial DHCP discovery).


## 4. Identifying the Affected Client

To validate internal host roles and directly confirm the SIEM alert, `known_hosts.log` and `conn.log` were cross-checked against `45.131.214.85`.

### Identify Candidate Internal Hosts

```bash
$ zeek-cut -d < known_hosts.log
2026-02-28T19:55:09+0000        10.2.28.2
2026-02-28T19:55:09+0000        10.2.28.88

$ zeek-cut id.orig_h < conn.log | sort | uniq -c | sort -rn | grep 10.2.28
    845 10.2.28.88
      2 10.2.28.2

$ zeek-cut id.resp_h < conn.log | sort | uniq -c | sort -rn | grep 10.2.28
    532 10.2.28.2
    114 10.2.28.255
      2 10.2.28.88
      1 10.2.28.1

```
`known_hosts.log` lists only two local hosts completing TCP three-way handshakes: `10.2.28.2` (Domain Controller, acting primarily as a responder with 532 connections) and `10.2.28.88` (acting as a client workstation originating 845 connections).

### Correlate with the Alerted C2 IP (`45.131.214.85`)

```bash
$ zeek-cut -d ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state history < conn.log | grep 45.131.214.85
2026-02-28T19:55:51+0000        CKmwAm1Al449VADos3      10.2.28.88      51912   45.131.214.85   443     tcp     http    15637.360059    61523   532     S1      ShADdaTX

```

Filtering `conn.log` for the SIEM-alerted IP `45.131.214.85` directly confirms that **`10.2.28.88`** initiated a long-lived TCP connection (UID: `CKmwAm1Al449VADos3`, duration: `15,637.36` seconds, or ~4.34 hours) to `45.131.214.85` on port `443` starting at `2026-02-28T19:55:51+0000`.

Although the connection uses port `443` (typically HTTPS/TLS), Zeek's protocol analyzer identifies the application-layer service as unencrypted `http`. This technique—running plaintext HTTP over port 443—is common among RATs attempting to blend in with encrypted web traffic while keeping the protocol lightweight.

For the remainder of the investigation, it is seted:

```bash
$ INF=10.2.28.88

```

## 5. Identifying the Workstation and User

To attribute the traffic from `10.2.28.88` to a specific physical device and domain user, `dhcp.log` and `kerberos.log` are ispected.

### MAC Address and Hostname: DHCP

```bash
$ zeek-cut -m < dhcp.log | grep -E "$INF|^ts"

ts      uids    client_addr     server_addr     mac     host_name       client_fqdn domain   requested_addr  assigned_addr   lease_time      client_message  server_message       msg_types       duration
1772308507.959671       CG26We1mzRxAgtBvS7,CCqyG119yLgSY56Zne   10.2.28.88      10.2.28.1    00:19:d1:b2:4d:ad       DESKTOP-TEYQ2NR DESKTOP-TEYQ2NR.easyas123.tech  mshome.net   10.2.28.88      10.2.28.88      604800.000000   -       -       REQUEST,REQUEST,ACK  2.829423
```

A device appear in `dhcp.log`: `00:19:d1:b2:4d:ad` completes a `REQUEST`/`ACK` lease with the gateway (`10.2.28.1`) for IP `10.2.28.88`.

Therefore, the infected Windows workstation is identified as:
* IP Address: `10.2.28.88`
* MAC Address: `00:19:d1:b2:4d:ad`
* Hostname: `DESKTOP-TEYQ2NR`
* FQDN: `DESKTOP-TEYQ2NR.easyas123.tech`

### User Account: Kerberos

The workstation session must be attributed to the Active Directory user account active during the compromise. Because Windows domain authentication relies on Kerberos, `kerberos.log` exposes client principals (`AS` and `TGS` exchanges) in telemetry.

```bash
$ zeek-cut id.orig_h id.resp_h request_type client service success < kerberos.log | grep -F "$INF" | sort -u
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH LDAP/EASYAS123-DC.easyas123.tech/easyas123.tech T
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH cifs/EASYAS123-DC       T
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH cifs/EASYAS123-DC.easyas123.tech        T
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH cifs/EASYAS123-DC.easyas123.tech/easyas123.tech T
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH ldap/easyas123-dc.easyas123.tech        T
10.2.28.88      10.2.28.2       AP      /EASYAS123.TECH ldap/easyas123-dc.easyas123.tech/easyas123.tech T
10.2.28.88      10.2.28.2       AS      brolf/EASYAS123 krbtgt/EASYAS123        F
10.2.28.88      10.2.28.2       AS      brolf/EASYAS123 krbtgt/EASYAS123.TECH   T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    LDAP/EASYAS123-DC.easyas123.tech/easyas123.tech T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    cifs/EASYAS123-DC       T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    cifs/EASYAS123-DC.easyas123.tech        T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    host/desktop-teyq2nr.easyas123.tech     T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    krbtgt/EASYAS123.TECH   T
10.2.28.88      10.2.28.2       TGS     brolf/EASYAS123.TECH    ldap/easyas123-dc.easyas123.tech        T
```

Both `AS` (Authentication Service) and `TGS` (Ticket Granting Service) exchanges clearly expose the domain user account `brolf` (`brolf/EASYAS123.TECH`).

The `AP` exchanges conceal the client name (standard Kerberos encryption), and the requested services (`LDAP`, `CIFS`, `krbtgt`) reflect routine domain activity.

The `TGS` request for `host/desktop-teyq2nr.easyas123.tech` corroborates the hostname obtained from `dhcp.log`.

### Display Name Resolution (DCE/RPC SAMR)

Reporting often requires the user's full display name in addition to the account identifier. Because `ldap_search.log` contained only CLDAP/Netlogon base discovery queries without user attributes, `tshark` is used to inspect raw DCE/RPC `samr` and `lsarpc` exchanges between the workstation and the Domain Controller.

```bash
$ tshark -r /pcaps/easy-as-123.pcap -Y "samr || lsarpc" | head -n 30
324  16.751868   10.2.28.88 → 10.2.28.2    SAMR 314 Connect5 request
  325  16.752287    10.2.28.2 → 10.2.28.88   SAMR 234 Connect5 response
  326  16.752289   10.2.28.88 → 10.2.28.2    SAMR 230 EnumDomains request
  327  16.752575    10.2.28.2 → 10.2.28.88   SAMR 378 EnumDomains response
  328  16.752787   10.2.28.88 → 10.2.28.2    SAMR 284 LookupDomain request,
  329  16.752862    10.2.28.2 → 10.2.28.88   SAMR 238 LookupDomain response
  330  16.752863   10.2.28.88 → 10.2.28.2    SAMR 258 OpenDomain request
  331  16.753303    10.2.28.2 → 10.2.28.88   SAMR 218 OpenDomain response
  332  16.753305   10.2.28.88 → 10.2.28.2    SAMR 246 OpenDomain request
  333  16.753692    10.2.28.2 → 10.2.28.88   SAMR 218 OpenDomain response
  334  16.753693   10.2.28.88 → 10.2.28.2    SAMR 300 LookupNames request[Long frame (74 bytes)]
  335  16.754105    10.2.28.2 → 10.2.28.88   SAMR 258 LookupNames response
  336  16.754106   10.2.28.88 → 10.2.28.2    SAMR 230 OpenUser request
  337  16.754569    10.2.28.2 → 10.2.28.88   SAMR 218 OpenUser response
  338  16.754570   10.2.28.88 → 10.2.28.2    SAMR 226 QueryUserInfo request
  339  16.755086    10.2.28.2 → 10.2.28.88   SAMR 862 QueryUserInfo response
  340  16.755088   10.2.28.88 → 10.2.28.2    SAMR 226 QuerySecurity request
  341  16.755542    10.2.28.2 → 10.2.28.88   SAMR 418 QuerySecurity response
  342  16.755544   10.2.28.88 → 10.2.28.2    SAMR 222 GetGroupsForUser request
  343  16.755925    10.2.28.2 → 10.2.28.88   SAMR 238 GetGroupsForUser response
  344  16.755926   10.2.28.88 → 10.2.28.2    SAMR 342 GetAliasMembership request
  345  16.756323    10.2.28.2 → 10.2.28.88   SAMR 226 GetAliasMembership response
  346  16.756324   10.2.28.88 → 10.2.28.2    SAMR 222 Close request
  347  16.756557    10.2.28.2 → 10.2.28.88   SAMR 218 Close response
  348  16.756558   10.2.28.88 → 10.2.28.2    SAMR 222 Close request
  349  16.756939    10.2.28.2 → 10.2.28.88   SAMR 218 Close response
  350  16.756940   10.2.28.88 → 10.2.28.2    SAMR 222 Close request
  351  16.757241    10.2.28.2 → 10.2.28.88   SAMR 218 Close response
  352  16.757242   10.2.28.88 → 10.2.28.2    SAMR 222 Close request
  353  16.757580    10.2.28.2 → 10.2.28.88   SAMR 218 Close response
```

Frame `339` contains the Domain Controller's SAMR `QueryUserInfo response`, returning account profile metadata.

```bash
$ $ tshark -r /pcaps/easy-as-123.pcap -Y "frame.number == 339" -V | grep "Full Name"
                    Full Name: 
                        Full Name
                            Full Name: Becka Rolf
```

This resolves the user identity as Becka Rolf.

## 6. Reconstructing C2 Activity: HTTP over Port 443

Because Zeek identified the connection `CKmwAm1Al449VADos3` to `45.131.214.85:443` as plaintext HTTP, inspect the application-layer traffic can be inspected directly using Zeek's `http.log` and `files.log`.

### HTTP Destinations Overview

The distribution of HTTP requests across destination hosts:

```bash
$ zeek-cut id.orig_h id.resp_h host < http.log | sort | uniq -c | sort -rn
    264 10.2.28.88      45.131.214.85   45.131.214.85
     11 10.2.28.88      23.218.232.148  msedge.b.tlu.dl.delivery.mp.microsoft.com
      7 10.2.28.88      23.218.232.166  msedge.b.tlu.dl.delivery.mp.microsoft.com
      6 10.2.28.88      23.218.232.183  msedge.b.tlu.dl.delivery.mp.microsoft.com
      6 10.2.28.88      23.218.232.142  msedge.b.tlu.dl.delivery.mp.microsoft.com
      3 10.2.28.88      23.213.232.198  ctldl.windowsupdate.com
      3 10.2.28.88      23.213.232.101  ctldl.windowsupdate.com
      3 10.2.28.88      199.232.210.172 ctldl.windowsupdate.com
      2 10.2.28.88      23.204.150.28   ocsp.digicert.com
      1 10.2.28.88      23.47.50.182    www.msftconnecttest.com
      1 10.2.28.88      23.218.232.161  acroipm2.adobe.com
      1 10.2.28.88      150.171.27.11   edge.microsoft.com

```

### Inspecting C2 Transactions in Chronological Order

```bash
$ zeek-cut -m -d < http.log | grep 45.131.214.85 | sort | head
2026-02-28T19:55:51+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 1 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - 1.1 NetSupport Manager/1.3 - 22  69  200 OK - - (empty) - - - FnXeUh3sAOtC8bJp8l - text/plain FtxLek1XLZB12owxg4 - text/plain
2026-02-28T19:55:51+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 2 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - 1.1 NetSupport Manager/1.3 - 244 153 200 OK - - (empty) - - - FNKZvi2GvzZKEhr3uc - text/plain FtRpHC3TNgBPRxM0m9 - text/plain
2026-02-28T19:55:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 3 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 76  0   -   -  - - (empty) - - - FLTTOd1MLFHF0qWJ6  - text/plain -                  - -
2026-02-28T19:55:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 4 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 77  0   -   -  - - (empty) - - - FzTlru3b8W5WjBsBN4 - text/plain -                  - -
2026-02-28T19:56:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 5 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - F1p4QzI3p7IZlgOZk  - text/plain -                  - -
2026-02-28T19:57:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 6 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - FxAqzEM0wphp1sqO2  - text/plain -                  - -
2026-02-28T19:58:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 7 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - FOIbMmnSD54xcSlvl  - text/plain -                  - -
2026-02-28T19:59:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 8 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - FQRpunkRqLOQj3Igk  - text/plain -                  - -
2026-02-28T20:00:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 9 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -   NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - Fj4JNk1cFdy3sLLC45 - text/plain -                  - -
2026-02-28T20:01:52+0000 CKmwAm1Al449VADos3 10.2.28.88 51912 45.131.214.85 443 10 POST 45.131.214.85 http://45.131.214.85/fakeurl.htm - -  NetSupport Manager/1.3 - 36  0   -   -  - - (empty) - - - FMhVWd4GLtxbmw2DX5 - text/plain -                  - -

```

All 264 HTTP transactions occur over a single persistent TCP connection(`CKmwAm1Al449VADos3`).

Every request uses the `POST` method to `http://45.131.214.85/fakeurl.htm`, uses the raw IP address as the `Host` header, and presents the explicit User-Agent string `NetSupport Manager/1.3`.

After the initial handshake/registration exchanges (transactions 1–4 at `19:55:51`–`19:55:52 UTC`), the client transitions into a strict 60-second periodic beacon (`19:56:52`, `19:57:52`, `19:58:52`, `19:59:52`, etc.), sending a 36-byte payload every minute.

## 7. Correlating Transferred Payloads (`files.log`)

By pivoting on the connection UID `CKmwAm1Al449VADos3` across all Zeek logs, it is confirmed that no SSL or notice records were generated for this flow, whereas 266 file transfer records were logged in `files.log` (264 request bodies + 2 response bodies):

```bash
$ grep -wcF "CKmwAm1Al449VADos3" conn.log http.log files.log ssl.log notice.log
conn.log:1
http.log:264
files.log:266
ssl.log:0
notice.log:0

```

Aggregating the transferred payloads by MIME type, size, and MD5 hash reveals the exact structure of the C2 session:

```bash
$ grep -E '^#|CKmwAm1Al449VADos3' files.log | zeek-cut mime_type total_bytes md5 | sort | uniq -c | sort -rn
    260 text/plain      36      d1f800d92f9783c66efbc5c6d36085bd
      1 text/plain      77      599e91bb46015034dd33d1e71fdd2f80
      1 text/plain      76      8739a21417617715a1f1f637cceac0ca
      1 text/plain      69      d802fdd3da6e63f03a3e1994fffcb161
      1 text/plain      244     eb025903f39be905dfb57ffccccdeeac
      1 text/plain      22      03bcd457b3b96337094e98626168f120
      1 text/plain      153     717dcf50b9ec9f3e6216a8fb34f17916
```

The hash aggregation confirms that 260 out of 264 outbound HTTP POST requests carry the exact same 36-byte payload (`d1f800d92f9783c66efbc5c6d36085bd`), proving automated, repetitive C2 keep-alive beaconing rather than interactive browsing or active data exfiltration during the capture window.

## 8. Summary of Investigation Findings

* Infected Windows Client IP Address: `10.2.28.88`
* Infected Windows Client MAC Address: `00:19:d1:b2:4d:ad` 
* Infected Windows Client Hostname: `DESKTOP-TEYQ2NR` (`DESKTOP-TEYQ2NR.easyas123.tech`)
* User Account Name: `brolf` (`brolf/EASYAS123.TECH`)
* User Full Name: Becka Rolf
* Malicious C2 Endpoint: `45.131.214.85:443` (unencrypted HTTP `POST` to `/fakeurl.htm`, User-Agent: `NetSupport Manager/1.3`, 60-second beaconing interval)
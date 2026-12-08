# Rubrik Cyber Range - Persistence Pack (v3)

Five-phase identity attack chain against the Zaffre Fashion Group lab,
run entirely from the Kali jump server, designed so that **every attack
maps to a Rubrik capability** and **nothing executes a process on a
sensored machine** (CrowdStrike EDR is present on every Windows box,
including the DCs - that is the point of the demo).

## The story in one line

A phished marketing user ends up owning the forest - without malware,
without touching a group, without a single EDR alert - and Rubrik is how
you prove it, contain it, and come back from it.

## Run order

```
1 -> 2 -> 3 -> 4 -> 5 -> p -> s -> [ADFR in Rubrik UI] -> v
```

| Menu | Phase | What it proves | Rubrik capability it sets up |
|------|-------|----------------|------------------------------|
| 1 | Kerberoast + crack | Any domain user can harvest & crack service-account tickets; svc_sql (DA) falls | ISPM/IOE: this misconfig is discoverable before attackers find it |
| 2 | DCSync | Full NTDS.dit exfil over replication protocol - no endpoint artifact | Activity logging sees the replication; anomaly detection on mass reads |
| 3 | Golden Ticket | 10-year forged TGT; full DC access via Kerberos+SMB reads only - **no command execution on the DC** | ADFR double krbtgt reset is what kills this |
| 4 | ACL persistence | AdminSDHolder FullControl + DCSync rights for a plain user; survives password resets and group cleanups | **Activity logging** (immutable AD change trail) catches the write, attributed to the performing account. NOT anomaly detection - a single ACL write is below its mass-change threshold |
| 5 | GPO persistence | Real GPO linked at domain root with a staged startup script; lives in AD + SYSVOL | Restoring to a point after the link **brings the GPO back** - recovery-point selection must be evidence-based |
| p | SYSVOL ransomware drop | Mass visible change | Anomaly detection (mass-change) + threat hunting by hash |
| s | Save pre-ADFR state | Preserves ticket + krbtgt for the proof | - |
| v | Verify recovery | Test 1-2: forged tickets dead. Test 3: did the ACL backdoor ride back? | The dwell-time / clean-point story |

## Key narrative rules (don't get these wrong in front of a customer)

1. **We never execute on the DC.** Remote process execution (wmiexec,
   psexec) is the one move EDR is built to catch - Phase 3 says this
   out loud. Everything is Kerberos/LDAP/SMB/DRSUAPI protocol traffic.
2. **ACL changes are caught by Rubrik's activity logging**, the immutable
   AD change audit trail - attributed to whichever account performed the
   write (svc_sql, or sally.clickall if Phase 4 used the Golden Ticket
   Kerberos path - the script tells you which). **Do not claim anomaly
   detection catches it.**
3. **ADFR clears the ACL backdoor only when the recovery point predates
   the change.** The activity log is how you pick that point. Test 3 in
   'v' demonstrates both outcomes - run the "backdoor survived" version
   first if you want the scare, then re-run ADFR with the earlier point.
4. **The GPO rides back in the restore** if it existed at backup time.
   Same lesson: point-in-time != clean.

## Failure behavior (v3)

Every phase now **fails loudly** instead of printing false success:

- Phase 1 verifies the cracked svc_sql password against the DC before
  saving it (writes `verified=yes/no` into `loot/svc_sql-creds.txt`).
- Phase 2 aborts if the dump has no krbtgt keys or the SID lookup fails.
- Phase 3 aborts if the forged ticket can't see admin shares.
- Phase 4 probes LDAP auth (NetBIOS NTLM -> FQDN NTLM -> LDAPS ->
  Golden-Ticket Kerberos) and aborts if all fail or a write fails.
- Phase 5 probes samba-tool auth the same way, then **verifies the
  SYSVOL files actually landed** by listing the share.

If a phase fails, read the banner - it names the likely cause and the
manual command to reproduce. 90% of lab failures are a stale
`loot/svc_sql-creds.txt`; menu option `r` + re-run from Phase 1 fixes it.

## Cleanup (between demo runs)

```bash
# ACL backdoors (run on Kali, as svc_sql):
impacket-dacledit -action remove -rights FullControl -principal sally.clickall \
    -target-dn "CN=AdminSDHolder,CN=System,DC=zaffrefashiongroup,DC=com" \
    "ZAFFREFASHION/svc_sql:<password>@ZF-DC1.zaffrefashiongroup.com" -dc-ip 10.0.2.31
impacket-dacledit -action remove -rights DCSync -principal sally.clickall \
    -target-dn "DC=zaffrefashiongroup,DC=com" \
    "ZAFFREFASHION/svc_sql:<password>@ZF-DC1.zaffrefashiongroup.com" -dc-ip 10.0.2.31

# GPO (GUID printed at the end of Phase 5):
samba-tool -H ldap://10.0.2.31 -U 'svc_sql%<password>' gpo del "{GUID}"

# Kali side: menu option 'r' clears loot/
```

See CHANGELOG.md for what changed in v3 and why.

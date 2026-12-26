# Brute-Force Detection and Password-Spraying Analysis Using Splunk

## Project Overview

This project demonstrates a Security Operations Center (SOC)
investigation of Windows authentication events using Splunk Enterprise.
The objective was to identify repeated failed logons, examine source-IP
and username patterns, correlate failed and successful authentication
events, and assess whether the observed behaviour was consistent with
distributed password spraying or password guessing.

**Investigation assessment:** The observed pattern is strongly
consistent with *simulated distributed password-spraying or low-volume
distributed password-guessing behaviour*. The exact technique is not
independently confirmed because the dataset does not contain
attempted-password values.

> **Important:** This is a training investigation using a synthetic
> dataset. The findings must not be presented as a confirmed real-world
> incident or as attribution to real attackers.

## Objectives

-   Import and validate Windows authentication events in Splunk.
-   Identify failed logons using Windows Event ID `4625`.
-   Analyse failures by username, source IP, and time interval.
-   Identify source IPs attempting authentication against multiple
    accounts.
-   Examine the distribution of failures per source-IP/account/time
    combination.
-   Correlate failed and successful logons while avoiding unsupported
    compromise claims.
-   Document evidence, indicators, queries, findings, and limitations.

## Tools and Technologies

-   Windows 11
-   Splunk Enterprise
-   Splunk Search Processing Language (SPL)
-   PowerShell (for file hashing and Base64 decoding)
-   Synthetic Windows Security event log dataset

## Dataset and Evidence

**Dataset:** `windows_security_events.log`\
**Dataset repository:** [SOC Log Analysis
Datasets](https://github.com/mahialjaber/SOC-Log-Analysis-Datasets)\
**Splunk index:** `soc_bruteforce`\
**Splunk host value:** `SOC-Windows-Lab`\
**Sourcetype used during upload:** `soc:windows:security`

The supplied log is a simplified key-value text dataset, not native
Windows Security XML. The dataset contains simulated security events and
must be treated as training telemetry.

### Recorded acquisition hashes

  --------------------------------------------------------------------------------------------------------
  Evidence item                       SHA-256
  ----------------------------------- --------------------------------------------------------------------
  `windows_security_events.log.zip`   `3F3888BF099936B5AF0FCEE202ABF0D97D975019E84736AF33E878B38C9CC446`

  Extracted                           `6E772ABFEB1FF29E06592B9660F91E33EB3EC89B161FD6CB5A9CD11C76817B72`
  `windows_security_events.log`       
  --------------------------------------------------------------------------------------------------------

These hashes are recorded reference values for subsequent integrity
checks. They do not independently prove the dataset's authenticity or
its integrity before acquisition. Preserve the original archive and
extracted source file; conduct analysis on a working copy.

## Investigation Methodology

1.  Prepared a local Splunk Enterprise environment.
2.  Created the dedicated `soc_bruteforce` index.
3.  Uploaded the authentication dataset.
4.  Validated event ingestion and key fields.
5.  Counted failed logons by source IP and username.
6.  Examined hourly and 15-minute failure patterns.
7.  Correlated source IPs with targeted usernames.
8.  Compared failed and successful authentication events.
9.  Examined per-IP, per-account failure counts.
10. Reviewed available fields and the dataset's simulation label.
11. Documented findings and limitations.

## Key Findings

### 1. Failed authentication volume

Splunk returned **5,129 Event ID `4625` records**. The account-level
distribution was:

  Account             Failed logons
  ----------------- ---------------
  `Administrator`             1,319
  `guest`                     1,297
  `svc_backup`                1,260
  `admin`                     1,253
  **Total**               **5,129**

The similar counts show repeated failures across four accounts. This is
an indicator of multi-account targeting, not proof of password spraying
by itself.

### 2. Wide-net activity over 15-minute intervals

The supplied analysis showed, in each of the 20 displayed 15-minute
intervals:

-   98--139 failed logons.
-   60--78 distinct source IPs.
-   The same four targeted accounts: `Administrator`, `admin`, `guest`,
    and `svc_backup`.

These are the displayed intervals, not a claim that every interval in
the full dataset had identical values.

### 3. Individual source IPs targeting multiple accounts

Among the 30 displayed source-IP/15-minute records:

-   12 records showed attempts against all four monitored accounts.
-   18 records showed attempts against three accounts.
-   The highest displayed count was seven failed attempts from one
    source IP in one 15-minute interval.

This supports the observation that some individual source IPs attempted
multiple usernames in the same time bucket. The top-30 output is a
sample of the highest-count records, not a full-population count.

### 4. Low-volume failure distribution

The complete distribution of source-IP/account/15-minute combinations
was:

    Failed attempts in a combination   Number of combinations
  ---------------------------------- ------------------------
                                   1                    3,878
                                   2                       52
                                   3                       55
                                   4                        8
                           **Total**                **3,993**

Approximately **97.1%** of the combinations contained exactly one failed
attempt. This is consistent with low-volume distributed guessing
behaviour. It does not reveal which password was submitted.

### 5. Failed and successful logon context

An account-level Splunk screenshot showed:

  Account             Failed logons   Successful logons
  ----------------- --------------- -------------------
  `Administrator`             1,319               3,887
  `guest`                     1,297                   0
  `svc_backup`                1,260               3,876
  `admin`                     1,253                   0
  **Total**               **5,129**           **7,763**

This is an aggregation by username across the selected time range and
source IPs. It does **not** establish that a successful logon came from
an IP that generated failures, that success followed failure, or that an
account was compromised.

Separate chronological analysis of source IP `192.0.2.20` recorded
same-account failed-then-successful sequences for `svc_backup` and
`Administrator`. These sequences warrant attention but do not prove
compromise or causation.

### 6. Dataset simulation label

The `attack` field returned `SIMULATED_FAILED_LOGON` for all 5,129
failed-logon records. This identifies the records as simulated
failed-logon activity in the dataset. It does not independently
establish the precise technique.

## Suspicious Observations and IOC Handling

The following values were observed in the supplied synthetic data. They
are retained as investigation context, **not actionable external threat
intelligence**.

  --------------------------------------------------------------------------------------------------
  Indicator / observation                            Context                 Assessment
  -------------------------------------------------- ----------------------- -----------------------
  `192.0.2.20`                                       Used in source-IP       Address is in the
                                                     authentication          documentation-only
                                                     correlation             `192.0.2.0/24` range;
                                                                             do not attribute or
                                                                             block as an external
                                                                             attacker.

  `10.0.0.0/8` addresses                             Source IPs in the       Private address space;
                                                     dataset                 not public attacker
                                                                             infrastructure.

  `192.0.2.0/24` addresses                           Source IPs in the       Reserved documentation
                                                     dataset                 range.

  `malicious.example`                                Appeared in a logged    Reserved example
                                                     command line            domain; not a live
                                                                             malicious-domain IOC.

  `mshta.exe http://malicious.example/payload.hta`   Logged command-line     Suspicious command-line
                                                     string associated with  observation; execution
                                                     a `svc_backup` event in was not established.
                                                     the investigation notes 

  `powershell.exe -enc SQBFAFgA`                     Logged command-line     Base64 value decoded as
                                                     string associated with  `IEX` using UTF-16LE;
                                                     an `Administrator`      full expression and
                                                     event in the            execution outcome were
                                                     investigation notes     not established.

  `SIMULATED_FAILED_LOGON`                           `attack` field on all   Dataset simulation
                                                     5,129 failed-logon      label, not an IOC.
                                                     records                 
  --------------------------------------------------------------------------------------------------

The PowerShell and MSHTA observations are secondary to the
authentication investigation. They should not be described as confirmed
malware execution. The decoded value `IEX` is an alias for
`Invoke-Expression`; do not execute the observed string.

## Detection Logic -- Example SPL

### Failed logons by account

``` spl
index=soc_bruteforce event_id=4625
| stats count AS failed_attempts BY user
| sort - failed_attempts
```

### Wide-net failures in 15-minute buckets

``` spl
index=soc_bruteforce event_id=4625
| bin _time span=15m
| stats count AS failed_attempts
    dc(user) AS unique_users
    dc(source_ip) AS unique_source_ips
    values(user) AS targeted_users
    BY _time
| eval failures_per_user=round(failed_attempts/unique_users,2)
| sort - unique_users
```

### Source IPs targeting multiple accounts

``` spl
index=soc_bruteforce event_id=4625
| bin _time span=15m
| stats count AS failed_attempts
    dc(user) AS unique_users
    values(user) AS targeted_users
    BY _time source_ip
| where unique_users > 1
| sort - unique_users - failed_attempts
| head 30
```

### Full failure distribution per source-IP/account/time bucket

``` spl
index=soc_bruteforce event_id=4625
| bin _time span=15m
| stats count AS failed_attempts BY _time source_ip user
| stats count AS ip_account_combinations BY failed_attempts
| sort failed_attempts
```

See `Documentation/SOC_Brute_Force_Splunk_Queries.docx` for the full
query reference.

## Limitations

-   The dataset is synthetic and uses simplified key-value text logs
    rather than native Windows Security XML.
-   No attempted-password field was present. Common-password reuse
    across accounts cannot be tested.
-   No User-Agent, JA3/JA4, ASN, or legacy-authentication protocol
    fields were present. Those fingerprinting checks cannot be performed
    with this dataset.
-   `10.0.0.0/8` is private address space; `192.0.2.0/24` is reserved
    for documentation. These addresses do not support external attacker
    attribution.
-   A prior aggregation counted distinct source IPs across both Event
    IDs `4624` and `4625`; it must not be interpreted as a
    failed-logon-only source-IP count.
-   Account-level failed/successful totals do not prove a same-IP
    sequence or account compromise.
-   Suspicious process and command-line strings do not prove execution
    or malicious outcome.
-   The dataset label confirms simulated failed-logon records, not the
    exact simulated attack technique.

## Conclusion

The observed behaviour is **strongly consistent with simulated
distributed password spraying or low-volume distributed password
guessing**. The assessment is supported by repeated failures against
four accounts, activity across numerous source IPs, individual IPs
targeting multiple accounts within 15-minute buckets, and a failure
distribution dominated by one attempt per source-IP/account/time
combination.

The exact password strategy remains unconfirmed because
attempted-password values are unavailable. The dataset is synthetic, and
the evidence does not establish real-world attacker attribution or
account compromise.

## Repository Structure

``` text
SOC-Project-1-Brute-Force-Detection/
│
├── Dataset/
│   ├── Original/
│   └── Extracted/
│
├── Screenshots/
│
├── Documentation/
│   ├── SOC_Brute_Force_Investigation_Report.docx
│   ├── SOC_Brute_Force_IOC_Register.docx
│   └── SOC_Brute_Force_Splunk_Queries.docx
│
└── README.md
```

Confirm that the referenced documents and screenshots are present before
publishing. Only include screenshots that were actually captured during
the investigation.

## References

-   [SOC Log Analysis Datasets --
    GitHub](https://github.com/mahialjaber/SOC-Log-Analysis-Datasets)
-   [Splunk Search
    Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference)

# ARTEX → Xetra Defensive Mapping

Each ARTEX technique (what the offensive framework attempts) is mapped to the
Xetra checks that detect the gap it would exploit, and to MITRE ATT&CK. This
table is generated from `src/xetra/catalogue/artex_techniques.yaml`; run
`xetra catalogue` for the live view.

| ARTEX technique | Phase | MITRE | Xetra checks |
|-----------------|-------|-------|--------------|
| ARTEX-RECON-01 External service & port enumeration | recon | T1595.001, T1046 | network_exposure.listening_services, network_exposure.management_exposed |
| ARTEX-RECON-02 TLS / certificate weakness profiling | recon | T1595, T1592.004 | misconfig.weak_tls |
| ARTEX-RECON-03 Public metadata & secret harvesting | recon | T1592, T1589 | credentials.exposed_secrets, misconfig.verbose_banners |
| ARTEX-FOOT-01 Default & weak credential access | foothold | T1078.001, T1110 | credentials.default_accounts, credentials.weak_password_policy |
| ARTEX-FOOT-02 Unpatched known-vulnerability exploitation | foothold | T1190 | patching.outdated_packages, patching.eol_software |
| ARTEX-FOOT-03 Exposed admin interface / misconfig abuse | foothold | T1190, T1133 | network_exposure.management_exposed, misconfig.debug_endpoints |
| ARTEX-FOOT-04 Missing / weak authentication | foothold | T1133, T1078 | auth.unauthenticated_services, auth.mfa_gaps |
| ARTEX-ESC-01 Over-permissioned account abuse | escalate | T1078, T1098 | access.excessive_privilege, access.stale_accounts |
| ARTEX-ESC-02 Lateral movement via flat networks | escalate | T1021, T1210 | network_exposure.flat_network, credentials.credential_reuse |
| ARTEX-PERS-01 Weak logging / blind-spot exploitation | persist | T1562.008, T1070 | misconfig.logging_gaps |

The test suite (`tests/test_catalogue.py`) fails the build if any technique
loses its check or MITRE mapping, so coverage can't silently drift.

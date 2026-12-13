# Detection Rules — FloodLure
| Rule | Indicator | Defensive response |
|---|---|---|
| FL-01 | Urgent disaster/casualty lure | Independently verify sender and request |
| FL-02 | Compromised trusted sender context | Validate account activity and provenance |
| FL-03 | TAR.GZ with nested ZIP | Quarantine; inspect safely |
| FL-04 | Unexpected DLL loader activity | Review process tree and file origin |
| FL-05 | Sliver-like indicator and periodic beacon | Correlate EDR, DNS, proxy and firewall logs |
| FL-06 | Word/OLE extraction | Review document provenance and child processes |
Correlate signals; do not flag messages solely because they discuss a disaster.

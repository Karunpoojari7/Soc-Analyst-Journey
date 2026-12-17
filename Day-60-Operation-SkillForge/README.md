# Day 60 — Operation SkillForge
## Cybersecurity Skills Assessment Lab

**Theme:** Turn cybersecurity learning into measurable SOC analyst skills.
**Source inspiration:** The Hacker News cybersecurity courses/resources page features “41 Cybersecurity Courses. One Week to Level Up Your Skills.” This is a skills-practice lab, not an incident investigation.

## Objectives
- Parse basic security events.
- Classify suspicious activity and prioritise alerts.
- Practise authentication, endpoint, and network triage.
- Write concise analyst notes and verify evidence integrity.

## Run in Termux
```bash
pkg install python
cd Day-60-Operation-SkillForge
python scripts/analyze_events.py
python -m unittest discover -s tests -p 'test_*.py' -v
sha256sum -c evidence/sha256-manifest.txt
```

## Suggested one-week learning structure
1. Networking and security fundamentals.
2. Windows/Linux logs and authentication.
3. Phishing and email security.
4. Endpoint and malware indicators.
5. SIEM queries and alert triage.
6. Incident response and evidence handling.
7. Review, write a report, and identify skill gaps.

This is a suggested plan, not a syllabus attributed to the linked page. All records are fictional; no scanning, exploitation, credential collection, or external connections are performed.

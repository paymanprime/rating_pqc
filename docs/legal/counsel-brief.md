# Brief for counsel (sent by Friday 11 December, 12:00)

## Documents and what each gates

| Document | Drafted by | Decision due | Gates |
|---|---|---|---|
| Scanning conduct (`docs/policy/scanning-conduct.md`), opt-out and complaints | M with C | Mon 14, 17:00 | Any third-party handshake (Tue 15) |
| Free-check terms of use | M | Wed 16, 18:00 | Launch |
| Privacy notice and subprocessor list (AWS, SSLMate, mail providers) | M | Wed 16, 18:00 | Launch |
| Report wording and method note | C with M | Wed 16, 18:00 | Launch |

## Questions

1. Does handshake-only probing of third parties' public HTTPS endpoints, under
   our conduct, create risk under the Computer Fraud and Abuse Act or state
   computer-misuse laws? Is it consistent with AWS's acceptable-use policy,
   read with AWS's scanning guidelines?
2. The free check scans hosts that a third party (the submitter) names. Should
   the submitter affirm a business relationship with each supplier, or is that
   unnecessary when only public interfaces are touched?
3. What wording keeps a statement such as "will show a full-page warning in
   Chrome from 15 March" a dated, attributable observation rather than an
   actionable claim about the supplier?
4. May reports name suppliers and use their marks when sent to a customer of theirs?
5. Privacy: the lawful basis for processing the submitter's email and IP
   address; 30-day retention; disclosure of queried domain names to SSLMate;
   transfers outside the EU.
6. Is it acceptable to apply unverified opt-outs at once? Must the submitter
   be told that an endpoint was not measured because of an opt-out?
7. What disclaimer, limitation of liability and governing law should the free
   check carry?

## Gating rule (R-L1)

If the scanning-conduct decision has not arrived by 17:00 on Monday, the hand
check of 200 endpoints on Tuesday uses only our own endpoints, the lab, and
design partners who agree in writing. No other third-party endpoint is
contacted until the decision arrives.

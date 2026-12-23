# Threat Model — ZuriPay Wallet (Fintech wallet)

> **Fictional system.** ZuriPay Wallet is an invented template for a threat-modelling workshop. This report models a generic architecture, not a real product, and its scores are workshop judgements, not measurements.

- **Generated:** 2026-12-23
- **Method:** STRIDE-per-element over a data-flow diagram; risk = likelihood (1–5) × impact (1–5); mitigations mapped to OWASP ASVS-style control areas (mapped for discussion, not certified or verified).
- **Coverage:** 48/48 generated threats assessed; 48 with a mitigation selected.

## System summary

A fictional mobile-money wallet: customers hold balances, transfer to each other, and cash out through a payment partner. Support agents can view accounts and reverse transactions.

**Assets to protect:**
- Customer funds / ledger integrity
- Personal data (KYC)
- Authentication credentials
- Transaction history

## Data-flow diagram elements

| Element | Type | Description |
|---|---|---|
| Customer | actor | Wallet holder using the mobile app. |
| Mobile App | process | Android/iOS client on an untrusted device. |
| Wallet API | process | Authenticates users, moves money, enforces limits. |
| Fraud Check Service | process | Scores transfers, flags anomalies for review. |
| User & KYC Database | store | Identities, credentials, KYC documents. |
| Ledger Database | store | Balances and double-entry transaction records. |
| Support Agent | actor | Internal staff with account lookup and reversal rights. |
| Payment Partner | actor | External bank/processor for cash-out and top-up. |
| Mobile App → Wallet API | flow | HTTPS API calls (auth, transfer) |
| Wallet API → Ledger Database | flow | Debit / credit entries |
| Wallet API → User & KYC Database | flow | Auth & KYC lookups |
| Wallet API → Fraud Check Service | flow | Transfer scoring request |
| Wallet API → Payment Partner | flow | Cash-out instruction + webhook callback |
| Support Agent → Wallet API | flow | Admin console actions |

**Trust boundaries:**
- Customer device (untrusted)
- ZuriPay platform (trusted)
- Payment partner (semi-trusted)

## Risk summary

| Band | Inherent | Residual (after mitigation) |
|---|---|---|
| Critical | 3 | 0 |
| High | 29 | 2 |
| Medium | 16 | 45 |
| Low | 0 | 1 |
| Unassessed | 0 | 0 |

Bands: Critical 15–25 · High 10–14 · Medium 5–9 · Low 1–4.

### Highest residual risks

- **10 (High)** — Customer: Spoofing. An attacker impersonates Customer (stolen credentials, session hijack, fake identity) and acts with their privileges.
- **10 (High)** — Wallet API: Elevation of Privilege. A flaw in Wallet API lets a caller execute actions or reach data beyond their authorisation (broken access control, IDOR, injection to admin).
- **8 (Medium)** — Mobile App: Spoofing. An attacker impersonates Mobile App to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback).
- **8 (Medium)** — Mobile App: Information Disclosure. Mobile App leaks sensitive data via responses, errors, logs, or excessive data exposure.
- **8 (Medium)** — Wallet API: Spoofing. An attacker impersonates Wallet API to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback).

## Threat register

| Element | STRIDE | Threat | L×I | Inherent | Mitigation (ASVS-mapped) | Residual | Status | Notes |
|---|---|---|---|---|---|---|---|---|
| Customer | S — Spoofing | An attacker impersonates Customer (stolen credentials, session hijack, fake identity) and acts with their privileges. | 4×5 | 20 (Critical) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 10 (High) | Mitigation planned | Credential stuffing against wallet logins is the top account-takeover path; MFA + breached-password screening cuts likelihood, impact stays severe. |
| Wallet API | E — Elevation of Privilege | A flaw in Wallet API lets a caller execute actions or reach data beyond their authorisation (broken access control, IDOR, injection to admin). | 3×5 | 15 (Critical) | M03 Server-side authorisation on every object & function [V4 Access Control] | 10 (High) | Mitigation planned | IDOR on transfer/account endpoints would let one customer act on another's wallet. Per-object authorisation tests required. |
| User & KYC Database | I — Information Disclosure | Contents of User & KYC Database are read by unauthorised parties (breach, backup exposure, over-broad access). | 3×5 | 15 (Critical) | M06 Encryption at rest + key management [V8 Data Protection] | 8 (Medium) | Mitigation planned | KYC database breach = identity-theft material. Encryption, minimisation, strict access. |
| Mobile App | S — Spoofing | An attacker impersonates Mobile App to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback). | 3×4 | 12 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 8 (Medium) | Mitigation planned |  |
| Mobile App | T — Tampering | Mobile App code, configuration, or in-memory data is modified (injection, parameter tampering, compromised dependency). | 4×3 | 12 (High) | M04 Input validation & parameterised queries [V5 Validation, Sanitization & Encoding] | 6 (Medium) | Mitigation planned | Client is untrusted: amounts/limits re-validated server-side, never trust app-supplied balances. |
| Mobile App | I — Information Disclosure | Mobile App leaks sensitive data via responses, errors, logs, or excessive data exposure. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API | S — Spoofing | An attacker impersonates Wallet API to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback). | 3×4 | 12 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 8 (Medium) | Mitigation planned |  |
| Wallet API | T — Tampering | Wallet API code, configuration, or in-memory data is modified (injection, parameter tampering, compromised dependency). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API | I — Information Disclosure | Wallet API leaks sensitive data via responses, errors, logs, or excessive data exposure. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API | D — Denial of Service | Wallet API is flooded, crashed, or starved of resources (including expensive operations and retry storms). | 4×3 | 12 (High) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned | Transfer endpoint abuse / retry storms at payday peaks. Rate limits + idempotency. |
| Fraud Check Service | S — Spoofing | An attacker impersonates Fraud Check Service to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback). | 3×4 | 12 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 8 (Medium) | Mitigation planned |  |
| Fraud Check Service | T — Tampering | Fraud Check Service code, configuration, or in-memory data is modified (injection, parameter tampering, compromised dependency). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Fraud Check Service | I — Information Disclosure | Fraud Check Service leaks sensitive data via responses, errors, logs, or excessive data exposure. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| User & KYC Database | T — Tampering | Records in User & KYC Database are modified or deleted without authorisation or detection. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Ledger Database | I — Information Disclosure | Contents of Ledger Database are read by unauthorised parties (breach, backup exposure, over-broad access). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Support Agent | S — Spoofing | An attacker impersonates Support Agent (stolen credentials, session hijack, fake identity) and acts with their privileges. | 3×4 | 12 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 8 (Medium) | Mitigation planned |  |
| Payment Partner | S — Spoofing | An attacker impersonates Payment Partner (stolen credentials, session hijack, fake identity) and acts with their privileges. | 3×4 | 12 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 8 (Medium) | Mitigation planned |  |
| Mobile App → Wallet API | T — Tampering | Data on the Mobile App → Wallet API flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Mobile App → Wallet API | I — Information Disclosure | Sensitive data on the Mobile App → Wallet API flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → Ledger Database | T — Tampering | Data on the Wallet API → Ledger Database flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → Ledger Database | I — Information Disclosure | Sensitive data on the Wallet API → Ledger Database flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → User & KYC Database | T — Tampering | Data on the Wallet API → User & KYC Database flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → User & KYC Database | I — Information Disclosure | Sensitive data on the Wallet API → User & KYC Database flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → Fraud Check Service | T — Tampering | Data on the Wallet API → Fraud Check Service flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → Fraud Check Service | I — Information Disclosure | Sensitive data on the Wallet API → Fraud Check Service flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Wallet API → Payment Partner | T — Tampering | Data on the Wallet API → Payment Partner flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M08 Signed requests / message integrity [V9 Communications / V13 API] | 4 (Low) | Mitigation planned | Forged cash-out webhooks could mark failed payouts as settled. Signed callbacks with replay window. |
| Wallet API → Payment Partner | I — Information Disclosure | Sensitive data on the Wallet API → Payment Partner flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Support Agent → Wallet API | T — Tampering | Data on the Support Agent → Wallet API flow is altered in transit (amounts, identifiers, instructions). | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Support Agent → Wallet API | I — Information Disclosure | Sensitive data on the Support Agent → Wallet API flow is intercepted or sent to the wrong party. | 3×4 | 12 (High) | M03 Server-side authorisation on every object & function [V4 Access Control] | 8 (Medium) | Mitigation planned |  |
| Mobile App | E — Elevation of Privilege | A flaw in Mobile App lets a caller execute actions or reach data beyond their authorisation (broken access control, IDOR, injection to admin). | 2×5 | 10 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 5 (Medium) | Mitigation planned |  |
| Fraud Check Service | E — Elevation of Privilege | A flaw in Fraud Check Service lets a caller execute actions or reach data beyond their authorisation (broken access control, IDOR, injection to admin). | 2×5 | 10 (High) | M01 Strong authentication + MFA for sensitive roles [V2 Authentication] | 5 (Medium) | Mitigation planned |  |
| Ledger Database | T — Tampering | Records in Ledger Database are modified or deleted without authorisation or detection. | 2×5 | 10 (High) | M10 Idempotency + transaction integrity [V11 Business Logic] | 5 (Medium) | Mitigation planned | Ledger tampering is low-likelihood with app-only write access but catastrophic; double-entry + reconciliation is the safety net. |
| Customer | R — Repudiation | Customer performs a sensitive action and later denies it because logs are missing, incomplete, or editable. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Mobile App | R — Repudiation | Mobile App does not produce trustworthy audit evidence of who did what, when. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Mobile App | D — Denial of Service | Mobile App is flooded, crashed, or starved of resources (including expensive operations and retry storms). | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Wallet API | R — Repudiation | Wallet API does not produce trustworthy audit evidence of who did what, when. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Fraud Check Service | R — Repudiation | Fraud Check Service does not produce trustworthy audit evidence of who did what, when. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Fraud Check Service | D — Denial of Service | Fraud Check Service is flooded, crashed, or starved of resources (including expensive operations and retry storms). | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| User & KYC Database | D — Denial of Service | User & KYC Database is made unavailable (deletion, corruption, resource exhaustion, ransomware). | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Ledger Database | D — Denial of Service | Ledger Database is made unavailable (deletion, corruption, resource exhaustion, ransomware). | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Support Agent | R — Repudiation | Support Agent performs a sensitive action and later denies it because logs are missing, incomplete, or editable. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Payment Partner | R — Repudiation | Payment Partner performs a sensitive action and later denies it because logs are missing, incomplete, or editable. | 3×3 | 9 (Medium) | M05 Tamper-evident audit logging [V7 Error Handling & Logging] | 6 (Medium) | Mitigation planned |  |
| Mobile App → Wallet API | D — Denial of Service | The Mobile App → Wallet API flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Wallet API → Ledger Database | D — Denial of Service | The Wallet API → Ledger Database flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Wallet API → User & KYC Database | D — Denial of Service | The Wallet API → User & KYC Database flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Wallet API → Fraud Check Service | D — Denial of Service | The Wallet API → Fraud Check Service flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Wallet API → Payment Partner | D — Denial of Service | The Wallet API → Payment Partner flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |
| Support Agent → Wallet API | D — Denial of Service | The Support Agent → Wallet API flow is saturated or severed so legitimate traffic cannot pass. | 3×3 | 9 (Medium) | M09 Rate limiting, quotas & abuse controls [V11 Business Logic / V13 API] | 6 (Medium) | Mitigation planned |  |

## Assumptions

- Customers use personal Android/iOS devices; device compromise is out of scope for this model.
- The payment partner supports signed webhooks and TLS 1.2+.
- Support agents are employees on managed laptops with MFA.
- Balances are stored value; regulatory safeguarding is handled outside this workshop.

## Open questions

- What are the daily transfer limits per KYC tier, and who approves limit changes?
- How long are audit logs retained, and who can read them?
- What is the fraud team's review SLA for flagged transfers?
- Does the partner support idempotency keys on cash-out, or must we reconcile by reference?

## Method notes & limits

- STRIDE-per-element guarantees systematic coverage of the diagram, not completeness of imagination: business-logic abuse, insider misuse, and supply-chain compromise need attack trees / abuse cases alongside it.
- Likelihood × impact is an ordinal prioritisation aid, not a probability or expected-loss calculation.
- Mitigations are mapped to OWASP ASVS-style control areas for discussion. Mapping is not certification, verification, or a compliance claim.
- Residual risk assumes mitigations are implemented and tested; an unimplemented mitigation reduces nothing.

---

_Produced with the Threat Model Workshop lab by Ayomide Titus Alonge (Ibadan, Nigeria). Lab project — fictional templates, honest labels._

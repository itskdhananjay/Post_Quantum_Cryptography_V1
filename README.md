# PQC Banking Vault — Architecture & Data Flow Diagrams

This folder contains the visual **System Architecture Diagram**, **End-to-End Data Flow Diagram**, Mermaid source diagrams, and the step-by-step data flow specification for `pqc-banking-vault`.

## Visual Diagrams (Open in Any Browser or GitHub)
- **[architecture_diagram.svg](architecture_diagram.svg)** — 4-layer architecture showing Core Banking Clients → FastAPI Microservice → Hybrid PQC Vault Engine → Native Backends & PKCS#11 v3.2 HSM Boundary.
- **[data_flow_diagram.svg](data_flow_diagram.svg)** — Step-by-step Encrypt-then-Sign (Sender) → Wire Envelope → Verify-then-Decapsulate (Receiver) flow.
- **[DATA_FLOW_PROCESS.md](DATA_FLOW_PROCESS.md)** — Detailed stage-by-stage walkthrough, payload byte sizes, and security rejection gates.

---

## Interactive Mermaid Architecture Diagram

```mermaid
flowchart TB
    subgraph Clients["1. Core Banking Clients (Internal Network)"]
        RTGS["RTGS / SWIFT Gateway\n(Java / ISO 20022)"]
        LEDGER["Core Settlement Ledger\n(C++ / COBOL / Go)"]
        SIEM["SIEM / Compliance\n(GET /v1/audit)"]
    end

    subgraph Service["2. FastAPI Microservice Wrapper (pqc_banking.service)"]
        MW["Security Middleware\n413 Size Cap • 429 Rate Limit • HSTS/CSP"]
        AUTH["Bearer Auth (hmac.compare_digest)\n& Tenant Isolation Guard"]
        API["REST Endpoints\n/v1/identities • /v1/seal • /v1/open"]
    end

    subgraph Vault["3. Hybrid PQC Vault Engine (pqc_banking)"]
        KDF["Hybrid Key Combiner\nSHA3-512 Transcript + HKDF-SHA512"]
        AEAD["Dual-AEAD Cascade\nAES-256-GCM + ChaCha20-Poly1305\n+ HMAC-SHA3-256 Commitment"]
        ENV["Envelope & Replay Guard\nCanonical AAD • UTC Skew • MsgID Cache"]
    end

    subgraph Backends["4A. Crypto Backends"]
        NATIVE["Native Constant-Time\nliboqs (ML-KEM, ML-DSA, SLH-DSA)\nOpenSSL (X25519, Ed25519)"]
        FALLBACK["Pure-Python Fallback\nFIPS 203 + RFC 7748/8032/8439\n(Blocked when require_native=True)"]
    end

    subgraph HSM["4B. Hardware Security Module (pqc_banking.hsm)"]
        PKCS11["PKCS#11 v3.2 Adapter\nCKA_SENSITIVE=True\nCKA_EXTRACTABLE=False"]
        HW["FIPS 140-3 HSM / SoftHSM\nInside-HSM Sign & Decapsulate\nImmutable Audit Log"]
    end

    RTGS & LEDGER & SIEM -->|mTLS + Bearer Token| MW
    MW --> AUTH --> API
    API --> KDF & AEAD & ENV
    KDF & AEAD --> NATIVE & FALLBACK
    ENV & API -->|Opaque Handle IDs Only| PKCS11 --> HW
```

---

## Interactive Mermaid Data Flow Sequence

```mermaid
sequenceDiagram
    autonumber
    participant BankA as Originating Bank (Sender)
    participant HSM_A as Sender HSM (PKCS#11)
    participant Wire as Transport (TLS / MQ / Kafka)
    participant BankB as Receiving Bank (Receiver)
    participant HSM_B as Receiver HSM (PKCS#11)

    Note over BankA,HSM_A: SEALING PHASE (Encrypt-then-Sign)
    BankA->>BankA: Fetch Receiver Public Bundle (X25519 PK + ML-KEM-1024 PK)
    BankA->>BankA: X25519 ECDH + ML-KEM-1024 Encapsulate → (ct_c, ss_c), (ct_p, ss_p)
    BankA->>BankA: HKDF-SHA512(ss_c || ss_p, salt=SHA3-512(transcript)) → K1, K2, K_commit
    BankA->>BankA: Dual-AEAD Encrypt(plaintext, header_AAD) + HMAC-SHA3-256 Commit
    BankA->>HSM_A: Sign canonical transcript (Ed25519 + ML-DSA-87 handles)
    HSM_A-->>BankA: (sig_classical, sig_pqc) [Private keys never leave HSM]
    BankA->>Wire: Transmit PQCEnvelope JSON (~6.7–12 KB)

    Note over BankB,HSM_B: OPENING PHASE (Verify-then-Decapsulate)
    Wire->>BankB: Deliver PQCEnvelope JSON
    BankB->>BankB: Parse & enforce JSON depth (<=4), suite match, KeyRing status
    BankB->>BankB: Verify BOTH sig_classical AND sig_pqc FIRST
    BankB->>BankB: Check UTC clock skew (±300s) & ReplayProtectionCache (message_id)
    BankB->>HSM_B: Decapsulate ct_classical & ct_pqc using opaque handles
    HSM_B-->>BankB: (ss_classical, ss_pqc) [ML-KEM implicit rejection on tamper]
    BankB->>BankB: Re-derive K1, K2, K_commit → Verify commitment → Unwrap Dual-AEAD
    BankB->>BankB: zeroize() secret buffers → Return verified plaintext
```

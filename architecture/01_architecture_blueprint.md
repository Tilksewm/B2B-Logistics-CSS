# Task 1: Enterprise Security Architecture Blueprint — B2B Logistics & Supply Chain Management Portal

**System Name:** CargoVault — B2B Logistics & Supply Chain Management Portal  
**Business Purpose:** Cross-border container shipping platform used by global freight companies, exporters, and customs brokers to track cargo ships and intermodal trucks, store sensitive customs paperwork, and settle international shipping payments.  
**Compliance Alignment:** ISO/IEC 27001, C-TPAT / WCO SAFE Supply Chain Security, PCI-DSS v4.0 (Shipping Payments), GDPR Art. 32, OWASP API Security Top 10 (2023)

---

## 1. Business Goal & Five Whys Security Derivation

### 1.1 Primary Business Goal
Operate **CargoVault**, a high-availability B2B Logistics & Supply Chain Management Portal enabling international shippers and freight forwarders to track ocean containers and trucks in real time, archive confidential customs paperwork (Bills of Lading, Commercial Invoices, EORI/Tax IDs, HS Tariff Codes), and authorize high-value cross-border freight & customs duty payments up to \$5,000,000 USD per shipment with **99.95% uptime** and full regulatory non-repudiation.

### 1.2 Five Whys Root-Cause Derivation

| Why Iteration | Question & Root-Cause Insight | Derived Architectural Requirement |
| :--- | :--- | :--- |
| **Why 1** | *Why could CargoVault fail as an international enterprise logistics portal?*<br>Because leaked customs manifests (supplier pricing, buyer lists), tampered cargo GPS/container routing, fraudulent freight payment releases, or portal downtime would cause customs holds at ports, financial losses, and client defection. | Security controls must safeguard shipment/customs confidentiality, payment integrity, and continuous portal availability. |
| **Why 2** | *Why would a data leak, GPS manipulation, or unauthorized freight payment occur?*<br>Because external freight companies, trucking partners, and potential competitors connect over the public internet to portal APIs backed by credentials, customs tables, and payment ledgers. | Network trust boundaries must isolate public traffic (DMZ) from portal APIs (Application Zone) and sensitive databases (Data Zone). |
| **Why 3** | *Why do web portals suffer breaches or fraud even when HTTPS is enabled?*<br>Because unencrypted DB backups expose customs invoices, weak password hashes crack offline, unsigned `"alg":"none"` JWTs or IDOR bugs (`GET /api/record/{id}`) let rival shippers view competing manifests, and unverified payment logs let partners repudiate freight invoices. | Authenticated encryption at rest, memory-hard hashing, digital signatures (Task 2), plus MFA, pinned JWTs, RBAC, and ownership checks (Task 3) are essential. |
| **Why 4** | *Why do portal vulnerabilities or credential-stuffing attacks escalate into core database compromise?*<br>Because without perimeter containment, attackers probe internal database ports (`5432`), replay SQLi/JWT exploits across APIs, or flood tracking/login endpoints during peak port clearance windows. | Edge Cisco ASA firewall ACLs, Static NAT, ModSecurity WAF, Snort 3 IPS, and DevSecOps CI/CD gates (Task 4) must contain threats before they reach backend zones. |
| **Why 5** | *Why must every security control trace explicitly to the Data Flow Diagram?*<br>Because disconnected controls leave critical gaps between network firewalls, identity middleware, and database encryption; tracing controls directly to `DF-01`, `DF-02`, and `DF-03` ensures verifiable defense-in-depth. | Every Task 2, 3, and 4 implementation links directly to a Task 1 DFD store, endpoint, and STRIDE threat. |

### 1.3 Derived Security Goals (Directly Driving Tasks 2–4)

1. **SG-1 — Customs Paperwork & Shipment Confidentiality (Drives Task 2 AES-256-GCM, TLS 1.3 & Task 3 IDOR Prevention):**  
   Protect all confidential customs declarations, Bills of Lading, container tracking coordinates, and shipper tax IDs in `customs_shipment_records` with `AES-256-GCM` + row-bound AAD, enforce strict `TLS 1.3` in transit, and verify shipper ownership on `GET /api/record/{id}` so rival companies cannot read another company's shipments.
2. **SG-2 — Partner Identity, Role Separation & Payment Non-Repudiation (Drives Task 2 Argon2id, ECDSA P-256 & Task 3 JWT/MFA/RBAC):**  
   Hash logistics partner passwords in `user_credentials` with memory-hard `Argon2id`, enforce `pyotp` TOTP MFA, verify `HS256`-pinned JWTs across 3 roles (`Customer` [Shipper Co.], `Support` [Customs Coordinator], `Admin` [Compliance Admin]), and sign cross-border freight/duty payments in `shipping_payment_ledger` using `ECDSA P-256`.
3. **SG-3 — Multi-Zone Perimeter Segmentation & Availability (Drives Task 4 Cisco ASA, WAF, Snort IPS & DevSecOps):**  
   Enforce strict isolation between **DMZ (`172.16.10.0/24`)**, **Application Zone (`10.10.20.0/24`)**, and **Data Zone (`10.10.30.0/24`)** via Cisco ASA ACLs and Static NAT so external laptops can never reach internal customs databases directly, backed by WAF/IPS inspection and automated CI/CD security testing.

---

## 2. Scope Statement

### 2.1 IN Scope
- **DMZ / Perimeter Infrastructure (`172.16.10.0/24`):** Edge Cisco ASA firewall rules, Static NAT (`203.0.113.10 -> 172.16.10.10`), NGINX TLS 1.3 gateway, ModSecurity WAF rules, and Snort 3 IDS/IPS sensors.
- **Application Zone Services (`10.10.20.0/24`):** Logistics Auth/MFA/RBAC API (`POST /api/v1/auth/login`, `GET /api/v1/admin/audit-logs`), Customs & Container Tracking API (`GET /api/record/{id}`), and Cross-Border Shipping Payment Service (`POST /api/v1/payments/authorize`).
- **Data Zone Assets (`10.10.30.0/24`):** Encrypted database tables (`user_credentials`, `customs_shipment_records`, `shipping_payment_ledger`), AES-256-GCM encryption engine, Argon2id verifier, ECDSA P-256 signer, and KMS key custody.
- **DevSecOps Pipeline:** GitHub Actions SAST (`Bandit`), secret detection (`Gitleaks`), SCA (`pip-audit`), IaC scanning (`Trivy`), and automated `pytest` regression suite.

### 2.2 OUT of Scope
- **Physical Vessel & Truck Telemetry Hardware:** Satellite AIS transponders, cellular GPS trackers mounted physically on shipping containers/trucks, and port crane RFID scanners upstream of the API gateway.
- **Government Customs & Banking Clearing Networks:** External port authority EDI portals (e.g., CBP ACE, EU ICS2) and downstream SWIFT/SEPA settlement rails after CargoVault emits a signed payment instruction.
- **Partner Company Endpoints:** External exporter corporate laptops, trucking fleet dispatch tablets, and third-party browser endpoints.
- **Physical Data Center Infrastructure:** Colocation power/HVAC, biometric rack access, and physical fiber cabling.

---

## 3. SWOT Analysis

| Perspective | Positive Factors | Negative Factors |
| :--- | :--- | :--- |
| **Internal** | **Strengths (S)**<br>• Cohesive security-by-design linking DFD trust zones directly to cryptography, IAM, and Cisco ASA ACLs.<br>• Modern cryptographic suite: AES-256-GCM (AEAD), TLS 1.3 only, Argon2id, ECDSA P-256.<br>• Strict shipper ownership validation eliminating cross-company IDOR leaks of customs manifests.<br>• Role separation (`Customer`, `Support`, `Admin`) isolating customs coordinators from compliance audit logs. | **Weaknesses (W)**<br>• Key management complexity across DEK rotation, JWT HMAC secrets, and partner TOTP recovery.<br>• Memory-hard Argon2id adds CPU/RAM overhead during simultaneous port shift-change logins.<br>• WAF/Snort rules require continuous tuning to avoid false-positive drops on multi-line HS tariff JSON payloads.<br>• Single primary DB instance requires read-replica scaling for global multi-time-zone container tracking. |
| **External** | **Opportunities (O)**<br>• Cryptographic non-repudiation (`ECDSA P-256`) and strict data isolation accelerate C-TPAT, AEO, and ISO 27001 certification.<br>• High cargo-data confidentiality attracts enterprise manufacturers shipping high-value electronics/pharma.<br>• Automated DevSecOps pipeline speeds safe feature rollouts for new customs corridors.<br>• Modular crypto wrappers simplify future HSM and NIST post-quantum upgrades. | **Threats (T)**<br>• Corporate espionage via IDOR probing on `/api/record/{id}` to steal competitors' supplier pricing & customs invoices.<br>• Credential stuffing & AiTM phishing targeting `POST /api/v1/auth/login` to divert container routing.<br>• Direct port `5432` reconnaissance, JWT `alg:none` forgery, and API DoS floods against `203.0.113.10`.<br>• Long-term quantum threat ("Harvest Now, Decrypt Later") to ECC key exchange and ECDSA P-256 signatures. |

---

## 4. Data Flow Diagram (DFD) & Trust Boundaries

### 4.1 Trust Boundaries & Network Zones
1. **Untrusted External Zone (`203.0.113.0/24`, Gateway `203.0.113.1`, Static NAT VIP `203.0.113.10`):** Consecutive partner hosts `Shipper-Pacific-PC` (`203.0.113.2`), `Shipper-Nordic-PC` (`203.0.113.3`), `Customs-Broker-PC` (`203.0.113.4`), `Carrier-Vessel-Terminal` (`203.0.113.5`), and External Threat Actor `Attacker-Laptop` (`203.0.113.6`).
2. **Trust Boundary 1 (`TB-1`) — DMZ / Perimeter Zone (`172.16.10.0/24`):** Cisco ASA Edge Firewall (`outside` sec-level 0 -> `dmz` sec-level 50), Static NAT (`203.0.113.10 -> 172.16.10.10`), **Process `1.0` NGINX TLS 1.3 Gateway & ModSecurity WAF (`172.16.10.10:443`)**, and **Snort 3 IDS/IPS (`172.16.10.20`)**.
3. **Trust Boundary 2 (`TB-2`) — Application Zone (`10.10.20.0/24`):** Isolated backend tier (`inside/app` sec-level 80) hosting **Process `2.0` Partner Auth, TOTP MFA & RBAC API (`10.10.20.10:8443`)** and **Process `3.0` Container Tracking, Customs & Payment API (`10.10.20.20:8443`)**.
4. **Trust Boundary 3 (`TB-3`) — Data Zone (`10.10.30.0/24`):** Restricted database tier (`data` sec-level 100) hosting Core Encrypted DB (`10.10.30.10:5432`) with stores **`D1: user_credentials`**, **`D2: customs_shipment_records`**, **`D3: shipping_payment_ledger`**, and Internal KMS (`10.10.30.20:8200`).

### 4.2 Three Critical Data Flows

| Flow ID | Name | Source -> Destination Path | API Endpoint / Data Store | Security Sensitivity |
| :--- | :--- | :--- | :--- | :--- |
| **`DF-01`** | **Logistics Partner Auth & MFA Issuance** | `Shipper-Pacific-PC` (`203.0.113.2`) -> `[TB-1]` WAF (`172.16.10.10`) -> `[TB-2]` Auth API (`10.10.20.10`) -> `[TB-3]` `D1: user_credentials` (`10.10.30.10`) | `POST /api/v1/auth/login`<br>Store: `user_credentials` | Carries partner passwords, TOTP MFA codes, Argon2id hashes, and `HS256` JWTs. |
| **`DF-02`** | **Customs Paperwork, Container Tracking & Audit Retrieval** | Authenticated Shipper / Admin -> `[TB-1]` WAF -> `[TB-2]` Customs/Auth API (`10.10.20.20` / `.10`) -> `[TB-3]` `D2: customs_shipment_records` (`10.10.30.10`) | `GET /api/record/{id}`<br>`GET /api/v1/admin/audit-logs`<br>Store: `customs_shipment_records` | Carries Bill of Lading, Importer Tax ID/EORI, container GPS/vessel tracking, cargo value, and compliance logs. |
| **`DF-03`** | **Cross-Border Shipping Payment Authorization** | Authenticated Shipper -> `[TB-1]` WAF -> `[TB-2]` Payment API (`10.10.20.20`) -> `[TB-3]` `D3: shipping_payment_ledger` (`10.10.30.10`) | `POST /api/v1/payments/authorize`<br>Store: `shipping_payment_ledger` | Authorizes container freight & customs duty disbursements requiring integrity and non-repudiation. |

---

## 5. STRIDE Threat Model (6 Threats Across DF-01, DF-02 & DF-03)

| Threat ID | STRIDE Category | Target Flow & Component | Threat Scenario | Risk | End-to-End Mitigation Mapping (Tasks 2 -> 3 -> 4) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TH-01** | **Spoofing (S)** | **`DF-01`**<br>Process `2.0` Auth API & `D1: user_credentials` | Attacker cracks leaked shipper password hashes on GPUs or crafts an unsigned forged JWT (`"alg": "none"`) to impersonate a freight carrier or compliance admin. | **Critical** | **Task 2:** Memory-hard `Argon2id`.<br>**Task 3:** `pyotp` TOTP MFA in `login()` + strict `jwt.decode(..., algorithms=["HS256"])`.<br>**Task 4:** ModSecurity 900101 & Snort 1000003. |
| **TH-02** | **Tampering (T)** | **`DF-02` & `DF-03`**<br>Transit across `TB-1 -> TB-2` | MitM attacker intercepts and alters container GPS coordinates, customs HS tariff codes, or destination carrier IBAN in transit, or downgrades TLS ciphers. | **High** | **Task 2:** Enforce `TLS 1.3` only (`min=max=TLSv1_3`) + AES-GCM AAD tags.<br>**Task 4:** NGINX `ssl_protocols TLSv1.3;` + Snort 1000005 downgrade alerts. |
| **TH-03** | **Repudiation (R)** | **`DF-03`**<br>Payment API & `D3: shipping_payment_ledger` | Importer authorizes a \$185,000 ocean freight & customs duty release for Container `MSCU-908412-7` and later denies submitting the payment instruction. | **High** | **Task 2:** Sign canonical JSON payment payloads with `ECDSA (NIST P-256 + SHA-256)` stored in `shipping_payment_ledger`.<br>**Task 3:** MFA-verified session + immutable audit trail.<br>**Task 4:** Dedicated SIEM log subnet (`10.10.40.10`). |
| **TH-04** | **Information Disclosure (I)** | **`DF-02`**<br>`D2: customs_shipment_records` & `GET /api/record/{id}` | (a) Backup theft exposes unencrypted Bills of Lading & supplier pricing; (b) Rival company exploits IDOR on `/api/record/1002` to steal competitor's container manifests; (c) External port scan hits DB `:5432`. | **Critical** | **Task 2:** `AES-256-GCM` field encryption with `record_id`/`owner_user_id` AAD.<br>**Task 3:** Ownership validation `row.owner_user_id == current_user["sub"]`.<br>**Task 4:** Cisco ASA `OUTSIDE_IN` & `DMZ_IN` block direct access to `10.10.30.10:5432`. |
| **TH-05** | **Denial of Service (D)** | **`DF-01` & `DF-03`**<br>DMZ Gateway (`172.16.10.10`) & APIs | Credential-stuffing floods against Argon2id `/login` or volumetric HTTP/SYN floods block legitimate cargo ships from clearing customs on schedule. | **High** | **Task 4:** Cisco ASA connection caps, NGINX `limit_req` (5r/m on `/login`), ModSecurity 64KB payload cap, Snort IPS thresholds. |
| **TH-06** | **Elevation of Privilege (E)** | **`DF-02`**<br>`GET /api/v1/admin/audit-logs` & RBAC Middleware | Low-privilege `Customer` (shipper) or `Support` (customs clerk) calls compliance admin endpoints to inspect global audit trails or alter user permissions. | **Critical** | **Task 3:** Enforce `Customer`, `Support`, `Admin` roles via `@require_role("Admin")` over verified `HS256` JWT claims.<br>**Task 4:** GitHub Actions CI/CD (`Bandit` + `pytest`). |

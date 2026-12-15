

## Repository Layout

```text
.
├── architecture/
│   ├── 01_architecture_blueprint.md       # Business goals, Five Whys, Scope, SWOT, DFD spec, STRIDE
│   ├── dfd_logistics.png                  # Level-1 DFD with Trust Boundaries & DF-01..03
│   └── five_whys_diagram.png              # Five Whys -> 3 Security Goals flowchart
├── crypto/
│   ├── data_at_rest_aes_gcm.py            # AES-256-GCM + row AAD + SQLite demo + GCM vs CBC
│   ├── data_in_transit_tls13.py           # Strict TLS 1.3 server/client + downgrade rejection
│   ├── auth_hashing_argon2id.py           # Argon2id password hashing for user_credentials
│   ├── digital_signatures_ecdsa.py        # ECDSA (P-256) signing for shipping_payment_ledger
├── auth/
│   ├── database.py                        # Unified FastAPI + SQLite D1/D2/D3 store
│   ├── auth_service.py                    # login(), pyotp TOTP, HS256 JWT, @require_role
│   ├── records_service.py                 # Vulnerable vs Secure GET /api/record/{id} + DF-03
│   ├── api_server.py                      # Unified FastAPI application
│   └── auth_flow_diagram.png              # Auth, JWT pinning, RBAC & IDOR visual flow
├── network/
|   ├── cargovault_topology.pkt            # CISCO Packet tracer
│   ├── cisco_asa_pt_cli.txt               # Verified ASA 5506-X CLI (Static NAT & ACLs)
│   ├── network_topology.png               # Perimeter & segmentation topology diagram
│   ├── firewall_iptables_ufw.sh           # Host-level defense-in-depth firewall scripts
│   ├── nginx_modsecurity_waf.conf         # TLS 1.3 NGINX gateway + ModSecurity SecRules 900101–900105
│   ├── snort3_cargovault.rules            # Snort 3 inline IPS / passive IDS rules (SID 1000001–1000005)
│   ├── github_actions_devsecops.yml       # Automated SAST/SCA/Secret/IaC/Test CI/CD pipeline
├── tests/
│   └── test_security_architecture.py      # End-to-end pytest suite covering all 8 security controls
├── report/
│   └── B2B_Logistics Supply Chain Security Architecture Report.pdf
├── demo_live.py                           # Streamlined live runtime crypto/IAM/IDOR/ECDSA proof
└── requirements.txt
```

---

## Quick Start & Verification

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the streamlined live security runtime demo
python demo_live.py

# 3. Run the automated security test suite
python -m pytest -v tests/test_security_architecture.py

# 4. Run Python SAST static analysis
python -m bandit -r crypto auth network
```


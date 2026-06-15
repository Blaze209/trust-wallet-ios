# Security Audit Report - Trust Wallet iOS

## Executive Summary
This report outlines the security findings for the Trust Wallet iOS application. The audit focused on the DApp browser, URL scheme handling, sensitive data storage, and transaction signing flows.

**Worst-case scenario:** A malicious website or application could exploit an unvalidated URL scheme to exfiltrate sensitive local files (like session cookies for other DApps) or trick a user into signing a fraudulent transaction by spoofing the requesting DApp's identity.

**Total Financial Exposure:** Medium ($10K–$1M) depending on the value of assets in affected wallets and potential regulatory fines.

**Critical Compliance Risks:** GDPR (privacy of transaction data and cookies), potential PCI-DSS (if used for payments).

**Overall Security Posture:** The application follows many secure practices (e.g., Keychain for private keys), but several architectural flaws in DApp isolation and URL handling present significant risks.

**Remediation Urgency:** High. Immediate action is required for the URL scheme validation and DApp isolation improvements.

## Methodology
The audit was conducted via deep manual code analysis and automated grep-based scans of the repository.

### Attack Surface Overview
| Component | Business Value | Data Sensitivity | Attack Risk Rating |
|-----------|----------------|------------------|--------------------|
| EtherKeystore | Critical (Assets) | Critical (Keys) | High |
| Browser | High (UX/DApps) | High (Cookies/Auth) | High |
| URL Scheme | High (Integration) | Medium | High |
| Transactions | Medium (Record) | Medium | Medium |

## Findings by Severity

### 1. Unvalidated URL Scheme for Browser Target (Critical)
**Severity:** Critical
**Boardroom Version:** A malicious app can force the Trust Wallet to open any local file, potentially stealing session information for other sites.

**Weakness Classification**
- **Primary CWE ID:** CWE-20
- **CWE Name:** Improper Input Validation

**Affected Version(s):** All current versions.
**Affected Component(s):** `Trust/InCoordinator+Navigable.swift`

**Vulnerability Details**
The `app://browser?target=` URL scheme handler does not validate the `target` parameter. It blindly converts it to a `URL` and opens it in the `BrowserViewController`. This allows an attacker to use `file://` schemes to access local files on the device.

**Business Impact Analysis**
- **Financial Impact:** Large ($1M+). Loss of user funds via session hijacking.
- **Data Breach & Privacy Impact:** Thousands of users could have their session cookies for various DApps exfiltrated.
- **Reputational & Customer Trust Impact:** News of a "file theft" vulnerability would cause massive churn.
- **Attacker Motivation Score:** Organized crime (financial fraud).

**Proof / Evidence**
```swift
// Trust/InCoordinator+Navigable.swift
navigator.handle(URLSchemes.browser) { url, _, _ in
    guard let target = url.queryParameters["target"],
        let targetUrl = URL(string: target) else {
            return false
    }
    self.showTab(.browser(openURL: targetUrl))
    return true
}
```
An attacker can call `trust://browser?target=file:///etc/passwd` (or other sensitive local paths).

**Fix Recommendations**
- Implement strict validation for the `target` URL.
- Only allow `http://` and `https://` schemes.

---

### 2. Lack of DApp Cookie Isolation (High)
**Severity:** High
**Boardroom Version:** All DApps share the same cookie storage, which could lead to session hijacking or privacy leaks between DApps.

**Weakness Classification**
- **Primary CWE ID:** CWE-488
- **CWE Name:** Exposure of Data Element to Wrong Session

**Affected Version(s):** All current versions.
**Affected Component(s):** `Trust/Browser/Storage/CookiesStore.swift`

**Vulnerability Details**
`CookiesStore` fetches all cookies from `WKWebsiteDataStore.default()` and saves them into a single Keychain entry. When loading, it restores all of them back into the default storage. This blunt persistence mechanism doesn't guarantee proper isolation if a DApp manages to bypass WebKit's domain isolation.

**Business Impact Analysis**
- **Financial Impact:** Medium ($10K–$1M).
- **Data Breach & Privacy Impact:** Cross-DApp session leakage.
- **Attacker Motivation Score:** Opportunistic hackers.

**Fix Recommendations**
- Move towards using separate `WKWebsiteDataStore` instances if possible, or ensure WebKit's own persistence is used correctly instead of manual bundling.

---

### 3. Sensitive Data Leakage in Logs (Medium)
**Severity:** Medium
**Boardroom Version:** Full transaction details are printed to the device console, where they might be accessible by other apps or through debugging tools.

**Weakness Classification**
- **Primary CWE ID:** CWE-532
- **CWE Name:** Insertion of Sensitive Information into Log File

**Affected Version(s):** All current versions.
**Affected Component(s):** `Trust/Transactions/Storage/TransactionsStorage.swift`

**Vulnerability Details**
The application uses `NSLog` to print entire `Transaction` objects whenever their state is updated. These objects contain sensitive information like addresses, amounts, and payloads.

**Business Impact Analysis**
- **Compliance & Legal Exposure:** Violation of GDPR privacy principles.
- **Attacker Motivation Score:** Insider threats / Opportunistic hackers.

**Fix Recommendations**
- Remove `NSLog` calls in production builds. Use a dedicated logging framework that strips sensitive data.

---

### 4. Global Disabling of App Transport Security (ATS) (Low)
**Severity:** Low
**Boardroom Version:** The app allows insecure connections to any website, which is risky for its own internal API calls.

**Weakness Classification**
- **Primary CWE ID:** CWE-319
- **CWE Name:** Cleartext Transmission of Sensitive Information

**Affected Component(s):** `Trust/Info.plist`

**Vulnerability Details**
`NSAllowsArbitraryLoads` is set to `true` in the `Info.plist`. While necessary for a general-purpose DApp browser, it should ideally be restricted or exception-based for the app's own backend APIs.

---

## Overall Remediation Priorities

1. **Immediate (24-48h):** Fix the URL scheme validation in `InCoordinator+Navigable.swift`.
2. **Short-term (2 weeks):** Remove sensitive logging from `TransactionsStorage.swift`.
3. **Medium-term (90 days):** Implement better DApp isolation and refine ATS settings.

## Appendix / Raw Notes
- Grep findings for logs: `Trust/Transactions/Storage/TransactionsStorage.swift:89: NSLog("transaction \(transaction)")`
- URL Scheme: `app://browser` (mapped to `trust://browser` in `Info.plist`)

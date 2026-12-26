use crate::report::{ordered,Finding};
use serde_json::{json,Value};

pub const CONTROLS:[(&str,&str,&[&str]);27]=[
    ("Login that's secure","Verify authentication, session lifecycle, and MFA or equivalent controls against the application threat model.",&[]),
    ("API keys out","Confirm keys remain server-side, inspect bundle and repository exposure, and manage keys in a secret store.",&["HARDCODED_SECRET_REVIEW","PRIVATE_KEY_MATERIAL","PUBLIC_SECRET_VARIABLE"]),
    ("Database locked","Review database authentication, network reachability, least-privilege roles and row-level access.",&["DATABASE_CREDENTIAL_REVIEW"]),
    ("HTTPS only","Verify deployment redirects, certificate trust and TLS 1.2/1.3 configuration.",&["TLS_VERIFICATION_DISABLED","HSTS_MISSING","HSTS_INVALID_REVIEW"]),
    ("Passwords hashed","Verify stored credentials use Argon2id or bcrypt with appropriate salts and cost parameters.",&["PASSWORD_HASH_REVIEW"]),
    ("Forms checked server-side","Test server-side schema, length, type and authorization validation with synthetic valid and invalid input.",&["SQL_CONSTRUCTION_REVIEW"]),
    ("Scripts blocked","Review output encoding, escaping, sanitizer usage and CSP.",&["DOM_HTML_SINK","DYNAMIC_CODE_EXECUTION","CSP_MISSING","CSP_UNSAFE_EVAL"]),
    ("Weird logins logged","Verify authentication event logging, unusual activity alerts and redaction of credentials.",&[]),
    ("Admin locked","Use authorized test accounts to verify administrative role enforcement and object-level authorization.",&[]),
    ("Login limit","Confirm login and reset throttling and lockout behavior in a controlled staging environment.",&[]),
    ("Only my domain","Review explicit allowed origins, trusted host configuration and credentialed CORS behavior.",&["WILDCARD_CORS_REVIEW","CORS_CREDENTIAL_CONFIG","INSECURE_CONFIG_REVIEW"]),
    ("Security headers","Review CSP, HSTS, framing restrictions, nosniff and an appropriate referrer policy.",&["CSP_MISSING","CSP_UNSAFE_EVAL","FRAME_PROTECTION_REVIEW","NOSNIFF_MISSING","REFERRER_POLICY_MISSING","HSTS_MISSING","HSTS_INVALID_REVIEW"]),
    ("Cookie protected","Verify session cookies use HttpOnly, Secure and appropriate SameSite attributes.",&["COOKIE_HTTPONLY_REVIEW","COOKIE_SECURE_REVIEW","COOKIE_SAMESITE_REVIEW","BROWSER_CREDENTIAL_STORAGE"]),
    ("Forged requests blocked","Verify CSRF protection or suitable origin validation on state-changing authenticated requests.",&["CSRF_DISABLED_REVIEW"]),
    ("Reset links expire","Test short-lived, single-use password reset tokens and invalidation after use.",&[]),
    ("Uploads limited","Verify file size, type and permission limits; validate server-side content handling using benign test fixtures.",&[]),
    ("Price from the server","Confirm all prices, discounts, totals and currency values are calculated and validated server-side in test transactions.",&[]),
    ("Webhooks signed","Verify signatures against the raw request body, reject missing or invalid signatures and check replay protection using synthetic events.",&[]),
    ("Debug off","Verify production debug and detailed exception output are disabled.",&["DEBUG_SERVER_REVIEW","INSECURE_CONFIG_REVIEW"]),
    ("Env variables checked","Review deployment environment configuration, secret management, frontend prefixes and required-variable validation.",&["HARDCODED_SECRET_REVIEW","DATABASE_CREDENTIAL_REVIEW","PUBLIC_SECRET_VARIABLE"]),
    ("Dependencies updated","Review current dependency advisories, lockfile integrity and patch status with a dependency scanner.",&[]),
    ("Unused packages out","Review dependency inventory and application usage; remove unnecessary packages with regression tests.",&[]),
    ("Exposed files gone","Review deployed static roots, backups and configuration file exposure.",&["PUBLIC_SENSITIVE_FILE_REVIEW"]),
    ("Git history scanned","Review all required Git refs with an approved secret scanner; investigate potential secrets and record coverage.",&["HISTORY_SECRET_REVIEW","HISTORY_SCAN_LIMIT"]),
    ("Leaked key rotated","Confirm real exposed credentials were revoked or rotated; review affected deployments and logs.",&["HISTORY_SECRET_REVIEW","HARDCODED_SECRET_REVIEW","PRIVATE_KEY_MATERIAL","DATABASE_CREDENTIAL_REVIEW"]),
    ("Full review","Review scanner coverage, business logic, threat model, manual evidence and unresolved issues before release.",&["SOURCE_READ_INCOMPLETE","NO_SUPPORTED_FILES","SCAN_LIMIT","PYTHON_PARSE_INCOMPLETE","HISTORY_SCAN_LIMIT","SHELL_EXECUTION_REVIEW","UNSAFE_DESERIALIZATION_REVIEW"]),
    ("Try to break","Perform authorized security testing in a staging environment, using benign fixtures, explicit scope and documented remediation.",&[]),
];

pub fn report(findings:Vec<Finding>,coverage:Value,evidence:Option<Value>)->Result<Value,String>{
    let findings=ordered(findings);let evidence=evidence.unwrap_or_else(||json!({}));if !evidence.is_object(){return Err("Checklist evidence must be a JSON object keyed by control ID".into())}
    let mut rows=Vec::new();let mut counts=std::collections::BTreeMap::<String,usize>::new();let mut mapped=std::collections::BTreeSet::new();
    for (i,(title,verification,rules)) in CONTROLS.iter().enumerate(){let id=i+1;let key=id.to_string();let att=evidence.get(&key);if let Some(v)=att{if !v.is_object()||v.as_object().unwrap().len()!=2||!v.get("status").is_some()||!v.get("reference").is_some(){return Err(format!("Control {}: provide status and reference only",id))}let status=v["status"].as_str().unwrap_or("");let reference=v["reference"].as_str().unwrap_or("");if !["passed","failed","not_applicable"].contains(&status){return Err(format!("Control {}: status must be passed, failed or not_applicable",id))}if reference.is_empty()||reference.len()>120||reference.contains("://")||!reference.chars().all(|c|c.is_ascii_alphanumeric()||"_.:/ -".contains(c)){return Err(format!("Control {}: provide a short redacted evidence reference, not a URL or raw log",id))}}
        let relevant:Vec<_>=findings.iter().filter(|f|rules.contains(&f.rule.as_str())).collect();for r in *rules{mapped.insert(*r);}let status=if att.and_then(|x|x["status"].as_str())==Some("failed"){"manual_fail"}else if !relevant.is_empty(){"attention_required"}else if let Some(v)=att{if v["status"]=="passed"{"manual_pass"}else{"not_applicable"}}else{"not_verified"};*counts.entry(status.into()).or_default()+=1;
        rows.push(json!({"id":id,"title":title,"status":status,"verification":verification,"automated_signals":rules,"findings":relevant,"reviewer_evidence":att}));
    }
    let unmapped:Vec<_>=findings.iter().filter(|f|!mapped.contains(f.rule.as_str())).collect();Ok(json!({"kind":"27_point_security_checklist","coverage":coverage,"summary":counts,"controls":rows,"unmapped_findings":unmapped,"note":"Absence of scanner findings is not a pass. Manual attestations are supplied by the reviewer, not independently verified."}))
}

#[cfg(test)]mod tests{use super::*;#[test]fn keeps_all_controls_unverified_without_evidence(){let r=report(vec![],json!({}),None).unwrap();assert_eq!(r["controls"].as_array().unwrap().len(),27);assert_eq!(r["summary"]["not_verified"],27);} }

use crate::report::{finding, Finding};
use regex::Regex;
use serde_json::json;
use std::{collections::HashSet, fs, path::Path};
use walkdir::WalkDir;

const SKIP: &[&str] = &[".git",".hg",".svn","node_modules",".venv","venv",".envs","__pycache__","dist","build","vendor",".next",".cache","coverage"];
const SUFFIXES: &[&str] = &["py","js","jsx","ts","tsx","mjs","cjs","html","vue","svelte","astro","json","yaml","yml","toml","ini","cfg","properties","sql","sh","php","java","go","rs","cs","rb","kt","swift","xml"];
fn matches(pattern: &str, text: &str) -> bool { Regex::new(pattern).map(|r| r.is_match(text)).unwrap_or(false) }
fn is_js(s: &str) -> bool { ["js","jsx","ts","tsx","mjs","cjs","html","vue","svelte","astro"].contains(&s) }
fn is_placeholder(v: &str) -> bool { let x=v.trim().to_lowercase(); ["","changeme","change-me","replace-me","placeholder","example","dummy","your-api-key","your-secret","your-token","none","null","true","false"].contains(&x.as_str()) || ["your_","your-","example_","example-","dummy_","dummy-","placeholder_","${","$(","process.env.","os.getenv(","os.environ["].iter().any(|p| x.starts_with(p)) || (x.starts_with('<') && x.ends_with('>')) || (x.len()>3 && x.chars().collect::<HashSet<_>>().len()==1) }
fn add(out: &mut Vec<Finding>, rule:&str, sev:&str, path:&str, line:usize, msg:&str, rec:&str) { out.push(finding(rule,sev,path,line,msg,rec)); }

fn scan_lines(text: &str, path: &str, suffix: &str, env_file: bool) -> Vec<Finding> {
    let mut out=Vec::new();
    let assignment=Regex::new(r#"(?i)(?:^|[^\w-])[\"']?([A-Za-z_][\w-]*)[\"']?\s*[:=]\s*(?:[\"']([^\"'\r\n]{1,512})[\"']|([^\s#,;}{]{1,512}))"#).unwrap();
    let secret_name=Regex::new(r"(?i)(secret|api[_-]?key|access[_-]?token|auth[_-]?token|password|private[_-]?key|client[_-]?secret)").unwrap();
    let private=Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----").unwrap();
    for (idx,line) in text.lines().enumerate() { let n=idx+1; let trim=line.trim_start(); if ["#","//","/*","*","<!--"].iter().any(|p|trim.starts_with(p)) && !private.is_match(line) { continue; }
        if private.is_match(line) { add(&mut out,"PRIVATE_KEY_MATERIAL","high",path,n,"Private key material marker found; the key content is redacted.","Remove and rotate any real key; use a secret store."); }
        for cap in assignment.captures_iter(line) { let name=cap.get(1).unwrap().as_str(); let value=cap.get(2).or_else(||cap.get(3)).map(|m|m.as_str()).unwrap_or("");
            if secret_name.is_match(name) && matches(r"(?i)^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)",name) { add(&mut out,"PUBLIC_SECRET_VARIABLE","high",path,n,"Secret-like configuration uses a client-exposed variable prefix.","Keep secrets server-side and expose only public configuration."); }
            if ["DATABASE_URL","DB_URL","DB_CONNECTION_STRING"].contains(&name.to_uppercase().as_str()) && matches(r"(?i)^(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/@:]+:[^/@]+@",value) { add(&mut out,"DATABASE_CREDENTIAL_REVIEW","high",path,n,"Database connection string appears to contain an embedded credential; value redacted.","Use a secret manager and least-privilege database credentials."); }
            let config=["yaml","yml","toml","ini","cfg","properties"].contains(&suffix);
            if secret_name.is_match(name) && (cap.get(2).is_some() || env_file || config) && value.len()>=8 && !is_placeholder(value) { add(&mut out,"HARDCODED_SECRET_REVIEW","high",path,n,"Potential hard-coded credential detected; value redacted.","Verify whether it is real, rotate if exposed, and use a secret manager."); }
        }
        if matches(r"\bNODE_TLS_REJECT_UNAUTHORIZED\b[\s\"']*[:=]\s*[\"']?0\b",line) { add(&mut out,"TLS_VERIFICATION_DISABLED","high",path,n,"Node.js TLS verification appears disabled.","Restore certificate verification and configure trusted certificates."); }
        if matches(r"(?i)\b(DEBUG|CORS_ALLOW_ALL_ORIGINS)\b[\s\"']*[:=]\s*[\"']?(true|1)\b",line) { add(&mut out,"INSECURE_CONFIG_REVIEW","medium",path,n,"Debug or unrestricted cross-origin configuration is enabled.","Use production-safe settings and restrict trusted origins."); }
        if matches(r"(?i)\b(WTF_CSRF_ENABLED|CSRF_ENABLED|CSRF_PROTECT)\b[\s\"']*[:=]\s*[\"']?(false|0)\b",line) || matches(r"@(?:[A-Za-z_][\w]*\.)*csrf_exempt\b",line) { add(&mut out,"CSRF_DISABLED_REVIEW","medium",path,n,"CSRF protection appears disabled or exempted.","Review state-changing requests and enforce CSRF or appropriate origin checks."); }
        if is_js(suffix) {
            for (pat,rule,sev,msg,rec) in [(r"dangerouslySetInnerHTML|\.innerHTML\s*=","DOM_HTML_SINK","medium","Raw HTML rendering sink requires review.","Use textContent or framework escaping; sanitize necessary HTML."),(r"(^|[^\w.])eval\s*\(|\bnew\s+Function\s*\(","DYNAMIC_CODE_EXECUTION","high","Dynamic JavaScript code execution is present.","Replace dynamic execution with explicit parsing and dispatch."),(r"(?i)(localStorage|sessionStorage)\.setItem\s*\(\s*[\"'][^\"']*(token|secret|password)[^\"']*[\"']","BROWSER_CREDENTIAL_STORAGE","medium","Client-side credential storage requires review.","Prefer appropriate server-managed sessions and minimize browser-accessible secrets."),(r"origin\s*:\s*[\"']\*[\"']","WILDCARD_CORS_REVIEW","medium","Wildcard CORS origin appears in source.","Restrict origins to the application's requirements and review credential handling.")] { if matches(pat,line) { add(&mut out,rule,sev,path,n,msg,rec); } }
        }
        if suffix=="py" {
            for (pat,rule,sev,msg,rec) in [(r"\b(?:eval|exec)\s*\(","DYNAMIC_CODE_EXECUTION","high","Dynamic Python code execution is present.","Replace dynamic execution with explicit parsing and dispatch."),(r"\bsubprocess\.[A-Za-z_]+\s*\([^\n]*\bshell\s*=\s*True","SHELL_EXECUTION_REVIEW","high","Subprocess enables shell interpretation.","Use argument lists with shell=False and validate external inputs."),(r"\.run\s*\([^\n]*\bdebug\s*=\s*True","DEBUG_SERVER_REVIEW","medium","Application run call enables debug mode.","Disable debug mode in production."),(r"\b(?:requests|httpx)\.[A-Za-z_]+\s*\([^\n]*\bverify\s*=\s*False","TLS_VERIFICATION_DISABLED","high","HTTP client explicitly disables TLS verification.","Enable certificate verification using a trusted CA."),(r"\b(?:pickle\.)loads?\s*\(","UNSAFE_DESERIALIZATION_REVIEW","medium","Pickle deserialization requires trust-boundary review.","Do not deserialize untrusted pickle data; prefer simple data formats.")] { if matches(pat,line) { add(&mut out,rule,sev,path,n,msg,rec); } }
            if matches(r"\.(?:execute|executemany)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*[%+])",line) { add(&mut out,"SQL_CONSTRUCTION_REVIEW","medium",path,n,"SQL execution receives dynamically constructed text.","Use parameterized queries; review whether untrusted inputs reach the SQL text."); }
            if matches(r"hashlib\.(md5|sha1|sha256|sha512|blake2b|blake2s)\s*\([^)]*password",line) { add(&mut out,"PASSWORD_HASH_REVIEW","high",path,n,"Fast general-purpose hash is applied to a password-like value.","Use a dedicated password hashing algorithm such as Argon2id or bcrypt with suitable parameters."); }
        }
    } out
}

pub fn scan_tree(root: &Path) -> Result<(Vec<Finding>,serde_json::Value),String> {
    let root=root.canonicalize().map_err(|_|"Source path must be an existing directory")?; if !root.is_dir(){return Err("Source path must be an existing directory".into())}
    let mut out=Vec::new(); let(mut scanned,mut skipped,mut linked)=(0usize,0usize,0usize); let mut truncated=false;
    for item in WalkDir::new(&root).follow_links(false).into_iter().filter_entry(|e| e.depth()==0 || (!e.file_type().is_symlink() && !SKIP.contains(&e.file_name().to_string_lossy().as_ref()))) {
        let entry=match item { Ok(e)=>e,Err(_)=>{skipped+=1;continue;} }; if entry.depth()==0 {continue;} if entry.file_type().is_symlink() { if entry.file_type().is_dir(){linked+=1;} else {skipped+=1;} continue; } if !entry.file_type().is_file(){continue;}
        let path=entry.path(); let file=entry.file_name().to_string_lossy(); let env=file==".env" || file.starts_with(".env."); let suffix=path.extension().and_then(|s|s.to_str()).unwrap_or("").to_lowercase(); let rel=path.strip_prefix(&root).unwrap_or(path).to_string_lossy().replace('\\',"/");
        let parts:Vec<_>=Path::new(&rel).components().map(|c|c.as_os_str().to_string_lossy().to_lowercase()).collect(); let public=parts.iter().take(parts.len().saturating_sub(1)).any(|p|["public","static","www","webroot"].contains(&p.as_str()));
        let sensitive=file==".env" || (file.starts_with(".env.") && ![".env.example",".env.sample",".env.template"].contains(&file.as_ref())) || ["bak","sql","pem","key","pfx","p12"].contains(&suffix.as_str());
        if public && sensitive { add(&mut out,"PUBLIC_SENSITIVE_FILE_REVIEW","high",&rel,0,"Potential sensitive file is under a conventional public asset directory.","Verify deployed routing, remove sensitive artifacts, and rotate any exposed secrets."); }
        if !env && !SUFFIXES.contains(&suffix.as_str()) {continue;} if scanned+skipped>=5000 {truncated=true; add(&mut out,"SCAN_LIMIT","high",".",0,"File limit reached; scan is incomplete.","Scan smaller source directories."); break;}
        let metadata=match fs::metadata(path){Ok(m)=>m,Err(_)=>{skipped+=1;continue}}; if metadata.len()>1024*1024 {skipped+=1;continue;} let data=match fs::read(path){Ok(d)=>d,Err(_)=>{skipped+=1;continue}}; if data.len()>1024*1024 || data.contains(&0) {skipped+=1;continue;} let text=match String::from_utf8(data){Ok(s)=>s,Err(_)=>{skipped+=1;continue}};
        scanned+=1; out.extend(scan_lines(&text,&rel,&suffix,env));
    }
    if scanned==0 {add(&mut out,"NO_SUPPORTED_FILES","high",".",0,"No supported source or configuration files were scanned.","Select the application source root and rerun.");} if skipped>0 || linked>0 {add(&mut out,"SOURCE_READ_INCOMPLETE","high",".",0,"One or more eligible files or linked directories were skipped (size, encoding, link or access).","Review skipped source files separately.");}
    Ok((out,json!({"files_scanned":scanned,"files_skipped":skipped,"linked_directories_skipped":linked,"truncated":truncated})))
}

#[cfg(test)] mod tests { use super::*; #[test] fn detects_redacted_secret_and_no_leak(){let f=scan_lines("API_KEY='super-secret-value'","app.py","py",false);assert_eq!(f[0].rule,"HARDCODED_SECRET_REVIEW");assert!(!f[0].message.contains("super-secret"));} #[test] fn ignores_placeholder(){assert!(scan_lines("API_KEY='your-api-key'","a.py","py",false).is_empty());} }

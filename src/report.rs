use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Finding {
    pub rule: String,
    pub severity: String,
    pub location: String,
    pub line: usize,
    pub message: String,
    pub recommendation: String,
}

pub fn finding(rule: &str, severity: &str, location: &str, line: usize, message: &str, recommendation: &str) -> Finding {
    Finding { rule: rule.into(), severity: severity.into(), location: location.into(), line, message: message.into(), recommendation: recommendation.into() }
}

pub fn ordered(mut items: Vec<Finding>) -> Vec<Finding> {
    items.sort_by(|a,b| severity(&b.severity).cmp(&severity(&a.severity)).then_with(|| a.location.cmp(&b.location)).then_with(|| a.line.cmp(&b.line)).then_with(|| a.rule.cmp(&b.rule)).then_with(|| a.message.cmp(&b.message)));
    items.dedup(); items
}
pub fn severity(s: &str) -> u8 { match s { "high"=>3, "medium"=>2, "low"=>1, _=>0 } }
pub fn json_report(kind: &str, findings: Vec<Finding>, coverage: serde_json::Value) -> serde_json::Value {
    let findings = ordered(findings); let mut summary = BTreeMap::new();
    for s in ["info","low","medium","high"] { summary.insert(s, findings.iter().filter(|f| f.severity == s).count()); }
    serde_json::json!({"kind":kind,"coverage":coverage,"summary":summary,"findings":findings})
}
pub fn sarif_report(findings: Vec<Finding>) -> serde_json::Value {
    let findings = ordered(findings); let mut rules = BTreeMap::<String, serde_json::Value>::new();
    for f in &findings { rules.entry(f.rule.clone()).or_insert_with(|| serde_json::json!({"id":f.rule,"shortDescription":{"text":f.message},"help":{"text":f.recommendation},"defaultConfiguration":{"level":sarif_level(&f.severity)}})); }
    let results: Vec<_> = findings.iter().map(|f| { let mut physical = serde_json::json!({"artifactLocation":{"uri":f.location}}); if f.line > 0 { physical["region"] = serde_json::json!({"startLine":f.line}); }
        serde_json::json!({"ruleId":f.rule,"level":sarif_level(&f.severity),"message":{"text":format!("{} {}",f.message,f.recommendation)},"locations":[{"physicalLocation":physical}]}) }).collect();
    serde_json::json!({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"VibeSecOps","version":env!("CARGO_PKG_VERSION"),"rules":rules.into_values().collect::<Vec<_>>() }},"results":results}]})
}
fn sarif_level(s: &str) -> &'static str { match s { "high"=>"error", "medium"=>"warning", _=>"note" } }

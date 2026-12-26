mod checklist;mod gui;mod history;mod report;mod source;mod web;
use clap::{Parser,Subcommand,ValueEnum};
use std::{fs::OpenOptions,io::Write,path::PathBuf};

#[derive(Parser)]#[command(name="vibesecops",version,about="Local source, website header and security recommendation reviews")]
struct Args{#[command(subcommand)]command:Command}
#[derive(Subcommand)]enum Command{
    #[command(about="Review supported source and configuration files offline")]Source{directory:PathBuf,#[arg(long,value_enum,default_value="json")]format:Format,#[arg(long)]output:Option<PathBuf>,#[arg(long,value_enum,default_value="high")]fail_on:Threshold},
    #[command(about="Review headers of one explicit loopback URL")]Web{url:String,#[arg(long,default_value_t=3.0)]timeout:f64,#[arg(long,value_enum,default_value="json")]format:Format,#[arg(long)]output:Option<PathBuf>,#[arg(long,value_enum,default_value="high")]fail_on:Threshold},
    #[command(about="Review recent local Git history for redacted secret signals")]History{directory:PathBuf,#[arg(long,default_value_t=25)]max_commits:usize,#[arg(long,value_enum,default_value="json")]format:Format,#[arg(long)]output:Option<PathBuf>,#[arg(long,value_enum,default_value="high")]fail_on:Threshold},
    #[command(alias="checklist",about="Generate recommendations from source and optional history review")]Recommendations{directory:PathBuf,#[arg(long)]history:bool,#[arg(long,default_value_t=25)]max_commits:usize,#[arg(long)]evidence:Option<PathBuf>,#[arg(long)]require_complete:bool,#[arg(long)]output:Option<PathBuf>,#[arg(long,value_enum,default_value="high")]fail_on:Threshold},
    #[command(about="Open the local review interface")]Gui,
}
#[derive(Clone,Copy,ValueEnum)]enum Format{Json,Sarif}
#[derive(Clone,Copy,ValueEnum)]enum Threshold{Info,Low,Medium,High,None}
fn main(){let code=match run(Args::parse()){Ok(code)=>code,Err(e)=>{eprintln!("vibesecops: {e}");2}};std::process::exit(code)}
fn run(args:Args)->Result<i32,String>{if matches!(&args.command,Command::Gui){gui::serve()?;return Ok(0)}let mut findings:Vec<report::Finding>;let mut payload;let mut fmt=Format::Json;let mut output:Option<PathBuf>;let mut threshold:Threshold;let mut checklist_mode=false;let mut require_complete=false;
    match args.command{
        Command::Source{directory,format,output:o,fail_on}=>{let(f,c)=source::scan_tree(&directory)?;findings=f;payload=report::json_report("source",findings.clone(),c);fmt=format;output=o;threshold=fail_on;},
        Command::Web{url,timeout,format,output:o,fail_on}=>{let(f,c)=web::scan_web(&url,timeout)?;findings=f;payload=report::json_report("web",findings.clone(),c);fmt=format;output=o;threshold=fail_on;},
        Command::History{directory,max_commits,format,output:o,fail_on}=>{let(f,c)=history::scan_history(&directory,max_commits)?;findings=f;payload=report::json_report("history",findings.clone(),c);fmt=format;output=o;threshold=fail_on;},
        Command::Recommendations{directory,history:include_history,max_commits,evidence,require_complete:complete,output:o,fail_on}=>{let(f,c)=source::scan_tree(&directory)?;findings=f;let mut coverage=serde_json::json!({"source":c,"web":null,"history":null});if include_history{let(f,h)=history::scan_history(&directory,max_commits)?;findings.extend(f);coverage["history"]=h;}let ev=if let Some(p)=evidence{Some(serde_json::from_slice(&std::fs::read(p).map_err(|_|"Unable to read evidence JSON")?).map_err(|_|"Evidence file must contain valid JSON")?)}else{None};payload=checklist::report(findings.clone(),coverage,ev)?;checklist_mode=true;require_complete=complete;output=o;threshold=fail_on;},Command::Gui=>unreachable!()}
    if !matches!(fmt,Format::Json)&&!checklist_mode{payload=report::sarif_report(findings.clone())}let text=serde_json::to_string_pretty(&payload).map_err(|e|e.to_string())?+"\n";if let Some(path)=output{let mut file=OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{"Refusing to overwrite an existing output file".to_string()}else{e.to_string()})?;file.write_all(text.as_bytes()).map_err(|e|e.to_string())?}else{print!("{text}")}
    let limit=match threshold{Threshold::Info=>0,Threshold::Low=>1,Threshold::Medium=>2,Threshold::High=>3,Threshold::None=>4};let fail=findings.iter().any(|f|report::severity(&f.severity)>=limit)&&limit<4;let incomplete=checklist_mode&&require_complete&&(payload["summary"]["attention_required"].as_u64().unwrap_or(0)>0||payload["summary"]["not_verified"].as_u64().unwrap_or(0)>0);let manual=checklist_mode&&payload["summary"]["manual_fail"].as_u64().unwrap_or(0)>0;Ok(i32::from(fail||incomplete||manual))
}

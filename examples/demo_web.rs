use tiny_http::{Header,Response,Server};

fn main(){
    let server=Server::http("127.0.0.1:8766").expect("bind the local demo server");
    println!("Demo site: http://127.0.0.1:8766/secure and /insecure");
    for request in server.incoming_requests(){
        let (status,secure)=if request.url().starts_with("/secure"){(200,true)}else if request.url().starts_with("/insecure"){(200,false)}else{(404,false)};
        let mut response=Response::from_string("Local header review fixture. No application data is served.").with_status_code(status);
        if secure{for (key,value) in [("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'"),("X-Frame-Options","DENY"),("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer")]{response=response.with_header(Header::from_bytes(key,value).expect("valid static header"));}}
        let _=request.respond(response);
    }
}

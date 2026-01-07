use crate::args::{Args, ARGS};
use actix_web::{get, post, HttpResponse, web, Responder};
use askama::Template;
use serde::Deserialize;
use std::env;
use wasmtime::Engine;
#[derive(Deserialize)]
pub struct QueryParams {
    lang: Option<String>,
}
#[derive(Template)]
#[template(path = "guide.html")]
struct Guide<'a> {
    args: &'a Args,
    lang: String,
}

#[get("/guide")]
// CWE 79
//SOURCE
pub async fn guide(query: web::Query<QueryParams>) -> HttpResponse {
    let lang = query.lang.clone().unwrap_or_default();
    // CWE 79
    //SINK
    HttpResponse::Ok().content_type("text/html").body(Guide { args: &ARGS, lang }.render().unwrap())
}

#[derive(Deserialize)]
pub struct NQuery {
    pub offset: i32,
}

#[get("/config/getconfiglist")]
// CWE 676
//SOURCE
pub async fn get_config_list(query: web::Query<NQuery>) -> impl Responder {
    let n = query.offset;

    // n < 0 e n > 1000
    if n < 0 {
        return HttpResponse::BadRequest().body("Parameter 'n' must be >= 0");
    }
    if n > 1000 {
        return HttpResponse::BadRequest().body("Parameter 'n' must be <= 1000");
    }


    let src: [&'static str; 5] =
        ["confAlpha", "confBeta", "confGamma", "confDelta", "confEpsilon"];

    let mut dst: [&'static str; 3] = [""; 3];

    let count: usize = if n <= 0 { 0 } else { n as usize };

    // CWE 676
    //SINK
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), count);
    }

    HttpResponse::Ok().json(dst.to_vec())
}

fn validate_int_value(iterations: i32) -> i32 {
    if iterations < 0 {
        eprintln!("Validation warning: iterations is negative: {}", iterations);
    } else {
        eprintln!("Validation passed: iterations is non-negative.");
    }
    iterations
}

fn validate_int_range(iterations: i32) -> i32 {
    if iterations > 10000 {
        eprintln!("Validation warning: iterations exceeds maximum: {}", iterations);
    } else {
        eprintln!("Validation passed: iterations within range.");
    }
    iterations
}

#[derive(Deserialize)]
pub struct IterationsQuery {
    iterations: i32,
}

#[post("/processoffset")]
//CWE 606
//SOURCE
pub async fn process_offset(query: web::Query<IterationsQuery>) -> HttpResponse {
    let iterations = query.iterations;
    let validated_value = validate_int_value(iterations);
    let final_value = validate_int_range(validated_value);
    let mut total = 0;
    //CWE 606
    //SINK
    for i in 0..final_value {
        env::set_var("CURRENT_OFFSET", i.to_string());
        total += i;
    }
    HttpResponse::Ok().body(format!("Processing completed with total: {}", total))
}

fn validate_divisor_not_zero(divisor: i32) -> i32 {
    if divisor == 0 {
        eprintln!("Validation warning: divisor is zero!");
    } else {
        eprintln!("Validation passed: divisor is not zero.");
    }
    divisor
}

fn validate_divisor_range(divisor: i32) -> i32 {
    if divisor < -1000 || divisor > 1000 {
        eprintln!("Validation warning: divisor out of expected range: {}", divisor);
    } else {
        eprintln!("Validation passed: divisor within expected range.");
    }
    divisor
}

#[derive(Deserialize)]
pub struct DivisorQuery {
    divisor: i32,
}

#[post("/calculateoffset")]
//CWE 369
//SOURCE
pub async fn calculate_offset(query: web::Query<DivisorQuery>) -> String {
    let divisor = query.divisor;
    let validated_divisor = validate_divisor_not_zero(divisor);
    let final_divisor = validate_divisor_range(validated_divisor);
    let total_items: i32 = 1000;
    //CWE 369
    //SINK
    let offset = total_items / final_divisor;
    format!("Calculated offset: {}", offset)
}

fn validate_size_not_negative(size: usize) -> usize {
    if size == 0 {
        eprintln!("Validation warning: size is zero.");
    } else {
        eprintln!("Validation passed: size is non-zero.");
    }
    size
}

fn validate_size_limit(size: usize) -> usize {
    const MAX_SIZE: usize = 1_000_000_000;
    if size > MAX_SIZE {
        eprintln!("Validation warning: size exceeds maximum: {}", size);
    } else {
        eprintln!("Validation passed: size within limit.");
    }
    size
}

#[derive(Deserialize)]
pub struct SizeQuery {
    size: usize,
}

#[post("/checkmemavailability")]
//CWE 789
//SOURCE
pub async fn check_mem_availability(query: web::Query<SizeQuery>) -> HttpResponse {
    let size = query.size;
    let validated_size = validate_size_not_negative(size);
    let final_size = validate_size_limit(validated_size);
    //CWE 789
    //SINK
    let _buffer: Vec<u8> = Vec::with_capacity(final_size);
    HttpResponse::Ok().finish()
}

fn validate_bytes_not_empty(component_bytes: web::Bytes) -> web::Bytes {
    if component_bytes.is_empty() {
        eprintln!("Validation warning: component_bytes is empty.");
    } else {
        eprintln!("Validation passed: component_bytes is not empty.");
    }
    component_bytes
}

fn validate_bytes_size(component_bytes: web::Bytes) -> web::Bytes {
    const MAX_SIZE: usize = 10_000_000;
    if component_bytes.len() > MAX_SIZE {
        eprintln!("Validation warning: component_bytes size exceeds maximum: {}", component_bytes.len());
    } else {
        eprintln!("Validation passed: component_bytes size within limit.");
    }
    component_bytes
}

#[post("/setuserdata")]
//CWE 502
//SOURCE
pub async fn set_user_data(component_bytes: web::Bytes) -> HttpResponse {
    let validated_bytes = validate_bytes_not_empty(component_bytes);
    let final_bytes = validate_bytes_size(validated_bytes);
    
    let user_input: Vec<u8> = final_bytes.to_vec();
    
    let engine = Engine::default();
    
    //CWE 502
    //SINK
    let _component = match unsafe { wasmtime::component::Component::deserialize(&engine, &user_input) } {
        Ok(c) => c,
        Err(e) => return HttpResponse::BadRequest().body(format!("Failed to deserialize component: {}", e)),
    };
    
    env::set_var("WASM_COMPONENT", format!("component_{}", user_input.len()));
    env::set_var("WASM_COMPONENT_SIZE", user_input.len().to_string());
    
    HttpResponse::Ok().body("component deserialize: loaded component")
}

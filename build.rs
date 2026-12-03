// projects/sp-jwt-rust/build.rs
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}

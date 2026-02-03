use lddx::{DynamicDependencyParser};
use std::{env::args, error::Error, fs::File};

fn main() -> Result<(), Box<dyn Error>> {
    let args = args().skip(1).collect::<Vec<_>>();

    if args.len() != 1 {
        eprintln!("Usage: lddx <binary>");
        std::process::exit(1);
    }

    let binary_path = &args[0];
    let file = File::open(binary_path)?;

    // todo - support multiple binary formats on multiple systems
    Ok(())
}

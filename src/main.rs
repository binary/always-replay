use always_replay::patch;

fn main() {
    match patch() {
        Ok(()) => {
            println!("patched nvcontainer.exe")
        }
        Err(err) => {
            eprintln!("error: {}", err);
            std::process::exit(1);
        }
    }
}

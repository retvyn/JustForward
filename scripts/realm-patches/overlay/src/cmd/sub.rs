use std::fs;
use clap::{Command, ArgMatches};
use crate::conf::{FullConf, LegacyConf};

#[allow(clippy::let_and_return)]
pub fn add_all(app: Command) -> Command {
    let app = add_convert(app);
    app
}

pub fn add_convert(app: Command) -> Command {
    let cvt = Command::new("convert")
        .version("0.1.0")
        .about("convert your legacy configuration into an advanced one")
        .allow_missing_positional(true)
        .arg_required_else_help(true)
        .arg(clap::arg!([config]).required(true))
        .arg(
            clap::arg!(-t --type <type>)
                .required(false)
                .default_value("toml")
                .display_order(0),
        )
        .arg(clap::arg!(-o --output <path>).required(false).display_order(1));

    app.subcommand(cvt)
}

pub fn convert_legacy_bytes(input: &[u8], output_type: &str) -> Result<String, String> {
    let legacy: LegacyConf =
        serde_json::from_slice(input).map_err(|e| format!("failed to parse legacy json config: {}", e))?;
    let full: FullConf =
        FullConf::try_from(legacy).map_err(|e| format!("invalid legacy configuration: {}", e))?;

    match output_type {
        "toml" => toml::to_string(&full).map_err(|e| format!("failed to encode toml configuration: {}", e)),
        "json" => serde_json::to_string(&full).map_err(|e| format!("failed to encode json configuration: {}", e)),
        other => Err(format!(
            "unsupported output type '{}': expected 'toml' or 'json'",
            other
        )),
    }
}

pub fn handle_convert(matches: &ArgMatches) {
    let Some(config_path) = matches.get_one::<String>("config") else {
        eprintln!("missing required <config> path argument");
        std::process::exit(1);
    };
    let old = match fs::read(config_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("failed to read {}: {}", config_path, e);
            std::process::exit(1);
        }
    };

    let output_type = matches
        .get_one::<String>("type")
        .map(String::as_str)
        .unwrap_or("toml");

    let data = match convert_legacy_bytes(&old, output_type) {
        Ok(encoded) => encoded,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    if let Some(out) = matches.get_one::<String>("output") {
        if let Err(e) = fs::write(out, &data) {
            eprintln!("failed to write {}: {}", out, e);
            std::process::exit(1);
        }
    } else {
        println!("{}", data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convert_legacy_bytes_handles_valid_and_invalid_inputs_without_panicking() {
        let sample = br#"{"listening_addresses":["127.0.0.1"],"listening_ports":["8080"],"remote_addresses":["127.0.0.1"],"remote_ports":["9090"]}"#;

        let toml_out = convert_legacy_bytes(sample, "toml").expect("valid toml conversion");
        assert!(toml_out.contains("127.0.0.1:8080"));
        assert!(toml_out.contains("127.0.0.1:9090"));

        let json_out = convert_legacy_bytes(sample, "json").expect("valid json conversion");
        assert!(json_out.contains("127.0.0.1:8080"));

        let bad_type = convert_legacy_bytes(sample, "yaml").unwrap_err();
        assert!(bad_type.contains("unsupported output type"));

        let bad_json = convert_legacy_bytes(b"{not valid json", "toml").unwrap_err();
        assert!(bad_json.contains("failed to parse legacy json"));
    }
}

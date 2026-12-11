// This file is part of Rundler.
//
// Rundler is free software: you can redistribute it and/or modify it under the
// terms of the GNU Lesser General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later version.
//
// Rundler is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with Rundler.
// If not, see https://www.gnu.org/licenses/.

use std::{error, fs, io::ErrorKind, process::Command};

use serde_json::Value;

macro_rules! write_deployed_bytecode {
    ($version:literal, $contract_name:ident) => {
        let json_file = fs::File::open(concat!(
            "contracts/out/",
            $version,
            "/",
            stringify!($contract_name),
            ".sol/",
            stringify!($contract_name),
            ".json"
        ))?;
        let val: Value = serde_json::from_reader(json_file)?;
        let bytecode = val
            .get("deployedBytecode")
            .unwrap()
            .get("object")
            .unwrap()
            .as_str()
            .unwrap();
        fs::write(
            concat!(
                "contracts/out/",
                $version,
                "/",
                stringify!($contract_name),
                ".sol/",
                stringify!($contract_name),
                "_deployedBytecode.txt"
            ),
            bytecode,
        )
        .unwrap();
    };
}

fn main() -> Result<(), Box<dyn error::Error>> {
    // Watch only src subdirectories to avoid triggering on cache/lock file changes
    println!("cargo:rerun-if-changed=contracts/v0_6/src");
    println!("cargo:rerun-if-changed=contracts/v0_7/src");
    println!("cargo:rerun-if-changed=contracts/v0_8/src");
    println!("cargo:rerun-if-changed=contracts/v0_9/src");
    println!("cargo:rerun-if-changed=contracts/common/src");
    println!("cargo:rerun-if-changed=contracts/bytecode");
    generate_v0_6_bindings()?;
    generate_v0_7_bindings()?;
    generate_v0_8_bindings()?;
    generate_v0_9_bindings()?;
    generate_utils_bindings()?;
    Ok(())
}

fn generate_v0_6_bindings() -> Result<(), Box<dyn error::Error>> {
    run_command(
        &mut forge_build("v0_6", "src", "v0_6"),
        "https://getfoundry.sh/",
        "generate ABIs",
    )?;

    write_deployed_bytecode!("v0_6", CallGasEstimationProxy);
    write_deployed_bytecode!("v0_6", EntryPointSimulations);
    write_deployed_bytecode!("v0_6", VerificationGasEstimationHelper);

    Ok(())
}

fn generate_v0_7_bindings() -> Result<(), Box<dyn error::Error>> {
    run_command(
        &mut forge_build("v0_7", "src", "v0_7"),
        "https://getfoundry.sh/",
        "generate ABIs",
    )?;

    write_deployed_bytecode!("v0_7", CallGasEstimationProxy);
    write_deployed_bytecode!("v0_7", EntryPointSimulations);
    write_deployed_bytecode!("v0_7", VerificationGasEstimationHelper);
    write_deployed_bytecode!("v0_7", EntryPointSimulations);
    write_deployed_bytecode!("v0_7", ReservoirProbe);

    Ok(())
}

fn generate_v0_8_bindings() -> Result<(), Box<dyn error::Error>> {
    run_command(
        &mut forge_build("v0_8", "src", "v0_8"),
        "https://getfoundry.sh/",
        "generate ABIs",
    )?;

    write_deployed_bytecode!("v0_8", EntryPointSimulations);

    Ok(())
}

fn generate_v0_9_bindings() -> Result<(), Box<dyn error::Error>> {
    run_command(
        &mut forge_build("v0_9", "src", "v0_9"),
        "https://getfoundry.sh/",
        "generate ABIs",
    )?;

    write_deployed_bytecode!("v0_9", EntryPointSimulations);

    Ok(())
}

fn generate_utils_bindings() -> Result<(), Box<dyn error::Error>> {
    run_command(
        &mut forge_build("common", "src/utils", "utils"),
        "https://getfoundry.sh/",
        "generate ABIs",
    )?;

    Ok(())
}

fn forge_build(namespace: &str, src: &str, out: &str) -> Command {
    let mut cmd = Command::new("forge");

    cmd.arg("build")
        .arg("--root")
        .arg(format!("./contracts/{namespace}"))
        .arg("--contracts")
        .arg(src)
        .arg("--out")
        .arg(format!("../out/{out}"));

    cmd
}

fn run_command(
    command: &mut Command,
    install_page_url: &str,
    action: &str,
) -> Result<(), Box<dyn error::Error>> {
    let output = match command.output() {
        Ok(o) => o,
        Err(e) => {
            if let ErrorKind::NotFound = e.kind() {
                let program = command.get_program().to_str().unwrap();
                Err(format!(
                    "{program} not installed. See instructions at {install_page_url}"
                ))?;
            }
            Err(e)?
        }
    };
    if !output.status.success() {
        if let Ok(error_output) = String::from_utf8(output.stderr) {
            eprintln!("{error_output}");
        }
        Err(format!("Failed to {action}."))?;
    }
    Ok(())
}

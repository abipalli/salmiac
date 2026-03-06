/* Copyright (c) Fortanix, Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

mod network;
mod packet_capture;
mod parent;

use std::process;
use std::thread;

use api_model::ByteUnit;
use clap::{App, AppSettings, Arg, ArgMatches};
use log::{error, info, warn};
use shared::models::UserProgramExitStatus;

const DEFAULT_PARENT_WORKER_THREADS: usize = 2;
const PARENT_WORKER_THREADS_ENV: &str = "ENCLAVEOS_PARENT_WORKER_THREADS";

fn main() -> Result<(), String> {
    env_logger::init();
    let runtime = build_runtime()?;

    match runtime.block_on(async_main()) {
        Ok(UserProgramExitStatus::ExitCode(code)) => {
            info!("User program exits with code: {}", code);
            process::exit(code)
        }
        Ok(UserProgramExitStatus::TerminatedBySignal) => {
            info!("User program is terminated by signal.");
            process::exit(-1);
        }
        Err(e) => {
            error!("Parent exits with failure: {}", e);
            process::exit(-1);
        }
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(parent_worker_threads())
        .enable_all()
        .build()
        .map_err(|err| format!("Failed to build Tokio runtime: {:?}", err))
}

fn parent_worker_threads() -> usize {
    match std::env::var(PARENT_WORKER_THREADS_ENV) {
        Ok(value) => match value.parse::<usize>() {
            Ok(threads) if threads > 0 => threads,
            _ => {
                warn!(
                    "Invalid {} value {:?}; falling back to host parallelism",
                    PARENT_WORKER_THREADS_ENV,
                    value
                );
                default_parent_worker_threads()
            }
        },
        Err(_) => default_parent_worker_threads(),
    }
}

fn default_parent_worker_threads() -> usize {
    thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(DEFAULT_PARENT_WORKER_THREADS)
}

async fn async_main() -> Result<UserProgramExitStatus, String> {
    let matches = console_arguments();
    let parent_args = ParentConsoleArguments::new(&matches);

    parent::run(parent_args).await
}

struct ParentConsoleArguments {
    pub rw_block_file_size: ByteUnit,

    pub enclave_extra_args: Vec<String>,
}

impl ParentConsoleArguments {
    // 256MB converted to bytes
    const RW_BLOCK_FILE_DEFAULT_SIZE: u64 = 256 * 1024 * 1024;

    fn default_rw_block_file_size() -> ByteUnit {
        ByteUnit::new(ParentConsoleArguments::RW_BLOCK_FILE_DEFAULT_SIZE)
    }

    fn new(matches: &ArgMatches) -> Self {
        let rw_storage_size = std::env::vars()
            .find(|e| e.0 == "RW_STORAGE_SIZE")
            .map(|e| ByteUnit::from_str(&e.1));

        let rw_block_file_size = match rw_storage_size {
            Some(Ok(result)) => result,
            Some(Err(err)) => {
                warn!(
                    "Cannot parse RW_STORAGE_SIZE.{:?}. Setting read/write block file size to a default value of {}",
                    err,
                    ParentConsoleArguments::RW_BLOCK_FILE_DEFAULT_SIZE
                );
                ParentConsoleArguments::default_rw_block_file_size()
            }
            None => {
                warn!(
                    "RW_STORAGE_SIZE is not present. Setting read/write block file size to a default value of {}",
                    ParentConsoleArguments::RW_BLOCK_FILE_DEFAULT_SIZE
                );
                ParentConsoleArguments::default_rw_block_file_size()
            }
        };

        let enclave_extra_args = matches
            .values_of("unknown")
            .unwrap_or_default()
            .into_iter()
            .map(|e| e.to_string())
            .collect();
        info!("enclave_extra_args is {:?}", enclave_extra_args);

        Self {
            rw_block_file_size,
            enclave_extra_args,
        }
    }
}

fn console_arguments<'a>() -> ArgMatches<'a> {
    let result = App::new("Vsock proxy")
        .about("Vsock proxy")
        .setting(AppSettings::AllowExternalSubcommands)
        .setting(AppSettings::AllowLeadingHyphen)
        .setting(AppSettings::DisableVersion)
        .setting(AppSettings::DisableHelpFlags)
        // Together with settings `AppSettings::AllowExternalSubcommands` and `AppSettings::AllowLeadingHyphen`
        // this `arg()` will capture all not defined arguments
        .arg(Arg::with_name("unknown").multiple(true).allow_hyphen_values(true));

    result.get_matches()
}

use anyhow::Result;

use crate::ctx::Context;

use super::{check, internal, process, public, worktree};

use super::args::{Args, Commands, InternalCommands, ModifyConfig, PublicCommands, QueryConfig};

pub(crate) fn run(args: Args, ctx: impl Context) -> Result<()> {
    match args.command {
        Commands::Public(c) => run_public_command(c, ctx),
        Commands::Internal(c) => run_internal_command(c, ctx),
    }
}

fn run_internal_command(commands: InternalCommands, ctx: impl Context) -> Result<()> {
    worktree::use_plugin_dirs(&ctx)?;
    let cmd = internal::CommandContext::new(ctx);
    match commands {
        InternalCommands::Clean { file } => cmd.clean(file),
        InternalCommands::Smudge { file } => cmd.smudge(file),
        InternalCommands::Textconv { path } => cmd.textconv(path),
        InternalCommands::Process => process::serve(&cmd),
    }
}

fn run_public_command(commands: PublicCommands, ctx: impl Context) -> Result<()> {
    match commands {
        PublicCommands::On { trust } => return worktree::on(&ctx, trust),
        PublicCommands::Off => return worktree::off(&ctx),
        PublicCommands::Check { staged, paths } => return check::check(&ctx, staged, paths),
        PublicCommands::Sign => {
            let root = crate::git::Repository::workdir(ctx.repo());
            let version = crate::policy::sign(root)?;
            println!("signed policy v{version}: commit git-agecrypt.toml with it");
            return Ok(());
        }
        PublicCommands::Verify { trust } => {
            let root = crate::git::Repository::workdir(ctx.repo());
            let trust = match trust {
                Some(dir) => dir,
                None => crate::policy::trust_dir()?,
            };
            let policy = crate::policy::Policy::read(root)?;
            let signer = crate::policy::verify(&trust, &policy)?;
            crate::policy::check_accepted(root, &policy)?;
            println!("policy v{} signed by {signer}", policy.version()?);
            return Ok(());
        }
        _ => {}
    }
    let cmd = public::CommandContext::new(ctx);
    match commands {
        PublicCommands::On { .. }
        | PublicCommands::Off
        | PublicCommands::Check { .. }
        | PublicCommands::Sign
        | PublicCommands::Verify { .. } => unreachable!("handled above"),
        PublicCommands::Init { process } => {
            cmd.init(process)?;
        }
        PublicCommands::Rekey { paths } => cmd.rekey(paths)?,
        PublicCommands::Deinit => {
            cmd.deinit()?;
        }
        PublicCommands::Status => {
            cmd.status()?;
        }
        PublicCommands::Config(cfg) => match cfg {
            super::args::ConfigCommands::Add(what) => match ModifyConfig::from(what) {
                ModifyConfig::Identity(id) => cmd.add_identity(id)?,
                ModifyConfig::Recipient(paths, recipients) => {
                    cmd.add_recipients(recipients, paths)?
                }
                ModifyConfig::Named(name, paths, recipients) => {
                    cmd.add_named(name, recipients, paths)?
                }
            },
            super::args::ConfigCommands::Remove(what) => match ModifyConfig::from(what) {
                ModifyConfig::Identity(id) => cmd.remove_identity(id)?,
                ModifyConfig::Recipient(paths, recipients) => {
                    cmd.remove_recipients(recipients, paths)?
                }
                ModifyConfig::Named(..) => unreachable!("remove takes no --name"),
            },
            super::args::ConfigCommands::List(what) => match QueryConfig::from(what) {
                QueryConfig::Identities => cmd.list_identities()?,
                QueryConfig::Recipients => cmd.list_recipients()?,
            },
        },
    }
    Ok(())
}

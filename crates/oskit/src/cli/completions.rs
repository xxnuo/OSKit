//! Self-contained shell completion script generator for `oskit completions <shell>`.
//!
//! Dynamically inspects the [`clap::Command`] tree so generated scripts for
//! `bash`, `zsh`, `fish`, and `powershell` always reflect the current CLI
//! subcommands, nested subcommands, and options without requiring extra crates.

use std::fmt::Write as _;

use clap::{Command, ValueEnum};

/// Supported shells for `oskit completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// GNU Bash completion script.
    Bash,
    /// Zsh `#compdef` completion script.
    Zsh,
    /// Fish shell completion script.
    Fish,
    /// PowerShell `Register-ArgumentCompleter` script.
    #[value(alias = "pwsh")]
    Powershell,
}

#[derive(Debug, Clone)]
struct CommandSpec {
    path: Vec<String>,
    name: String,
    about: String,
    flags: Vec<FlagSpec>,
    subcommands: Vec<CommandSpec>,
}

#[derive(Debug, Clone)]
struct FlagSpec {
    short: Option<char>,
    long: Option<String>,
    about: String,
    takes_value: bool,
}

fn collect_spec(cmd: &Command, prefix: &[String]) -> CommandSpec {
    let mut path = prefix.to_vec();
    path.push(cmd.get_name().to_string());

    let about = cmd
        .get_about()
        .map(|s| s.to_string())
        .unwrap_or_default()
        .replace(['\r', '\n'], " ");

    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        let short = arg.get_short();
        let long = arg.get_long().map(str::to_string);
        if short.is_none() && long.is_none() {
            continue;
        }
        let help = arg
            .get_help()
            .map(|s| s.to_string())
            .unwrap_or_default()
            .replace(['\r', '\n'], " ");
        let takes_value = arg.get_action().takes_values();
        flags.push(FlagSpec {
            short,
            long,
            about: help,
            takes_value,
        });
    }
    if !flags.iter().any(|f| f.long.as_deref() == Some("help")) {
        flags.push(FlagSpec {
            short: Some('h'),
            long: Some("help".to_string()),
            about: "Print help".to_string(),
            takes_value: false,
        });
    }

    let mut subcommands = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        subcommands.push(collect_spec(sub, &path));
    }

    CommandSpec {
        path,
        name: cmd.get_name().to_string(),
        about,
        flags,
        subcommands,
    }
}

fn flatten_specs<'a>(spec: &'a CommandSpec, out: &mut Vec<&'a CommandSpec>) {
    out.push(spec);
    for sub in &spec.subcommands {
        flatten_specs(sub, out);
    }
}

fn flag_tokens(flags: &[FlagSpec]) -> Vec<String> {
    let mut out = Vec::new();
    for f in flags {
        if let Some(s) = f.short {
            out.push(format!("-{s}"));
        }
        if let Some(ref l) = f.long {
            out.push(format!("--{l}"));
        }
    }
    out
}

fn escape_single_quotes(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn escape_pwsh_single_quotes(s: &str) -> String {
    s.replace('\'', "''")
}

fn escape_zsh_desc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace(':', "\\:")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn generate_bash(root: &CommandSpec) -> String {
    let bin = &root.name;
    let mut all = Vec::new();
    flatten_specs(root, &mut all);

    let mut out = String::new();
    let _ = writeln!(out, "# Bash completion for {bin}");
    let _ = writeln!(out, "_{bin}_completions() {{");
    let _ = writeln!(out, "    local cur cmd_path i word");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    cmd_path=\"{bin}\"");
    let _ = writeln!(out, "    for ((i = 1; i < COMP_CWORD; i++)); do");
    let _ = writeln!(out, "        word=\"${{COMP_WORDS[i]}}\"");
    let _ = writeln!(out, "        case \"$word\" in");
    let _ = writeln!(out, "            -*) ;;");
    let _ = writeln!(out, "            *)");
    let _ = writeln!(out, "                case \"${{cmd_path}}:${{word}}\" in");

    for spec in &all {
        if spec.subcommands.is_empty() {
            continue;
        }
        let parent_key = spec.path.join(":");
        let subs: Vec<&str> = spec.subcommands.iter().map(|s| s.name.as_str()).collect();
        let _ = writeln!(
            out,
            "                    {parent_key}:{}) cmd_path=\"${{cmd_path}}:${{word}}\" ;;",
            subs.join("|")
        );
    }

    let _ = writeln!(out, "                esac");
    let _ = writeln!(out, "                ;;");
    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "    done");
    let _ = writeln!(out, "    local opts=\"\"");
    let _ = writeln!(out, "    case \"$cmd_path\" in");

    for spec in &all {
        let key = spec.path.join(":");
        let mut words: Vec<String> = spec.subcommands.iter().map(|s| s.name.clone()).collect();
        words.extend(flag_tokens(&spec.flags));
        let _ = writeln!(out, "        {key}) opts=\"{}\" ;;", words.join(" "));
    }

    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "    COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )");
    let _ = writeln!(out, "    return 0");
    let _ = writeln!(out, "}}");
    let _ = writeln!(
        out,
        "complete -F _{bin}_completions -o bashdefault -o default {bin}"
    );
    out
}

fn generate_zsh(root: &CommandSpec) -> String {
    let bin = &root.name;
    let mut all = Vec::new();
    flatten_specs(root, &mut all);

    let mut out = String::new();
    let _ = writeln!(out, "#compdef {bin}");
    let _ = writeln!(out);
    let _ = writeln!(out, "_{bin}() {{");
    let _ = writeln!(out, "    local cmd_path=\"{bin}\"");
    let _ = writeln!(out, "    local i word");
    let _ = writeln!(out, "    for ((i = 2; i < CURRENT; i++)); do");
    let _ = writeln!(out, "        word=\"${{words[i]}}\"");
    let _ = writeln!(out, "        [[ \"$word\" == -* ]] && continue");
    let _ = writeln!(out, "        case \"${{cmd_path}}:${{word}}\" in");

    for spec in &all {
        if spec.subcommands.is_empty() {
            continue;
        }
        let parent_key = spec.path.join(":");
        let subs: Vec<&str> = spec.subcommands.iter().map(|s| s.name.as_str()).collect();
        let _ = writeln!(
            out,
            "            {parent_key}:{}) cmd_path=\"${{cmd_path}}:${{word}}\" ;;",
            subs.join("|")
        );
    }

    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "    done");
    let _ = writeln!(out, "    local -a items");
    let _ = writeln!(out, "    case \"$cmd_path\" in");

    for spec in &all {
        let key = spec.path.join(":");
        let _ = writeln!(out, "        {key})");
        let _ = writeln!(out, "            items=(");
        for sub in &spec.subcommands {
            let desc = escape_zsh_desc(&sub.about);
            let _ = writeln!(out, "                '{}:{desc}'", sub.name);
        }
        for flag in &spec.flags {
            let desc = escape_zsh_desc(&flag.about);
            if let Some(s) = flag.short {
                let _ = writeln!(out, "                '-{s}:{desc}'");
            }
            if let Some(ref l) = flag.long {
                let _ = writeln!(out, "                '--{l}:{desc}'");
            }
        }
        let _ = writeln!(out, "            )");
        let _ = writeln!(out, "            ;;");
    }

    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "    _describe -t commands '{bin}' items");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "if [ \"$funcstack[1]\" = \"_{bin}\" ]; then");
    let _ = writeln!(out, "    _{bin} \"$@\"");
    let _ = writeln!(out, "else");
    let _ = writeln!(out, "    compdef _{bin} {bin}");
    let _ = writeln!(out, "fi");
    out
}

fn generate_fish(root: &CommandSpec) -> String {
    let bin = &root.name;
    let mut out = String::new();
    let _ = writeln!(out, "# Fish completion for {bin}");

    fn emit_fish_cmd(bin: &str, spec: &CommandSpec, out: &mut String) {
        let cond = if spec.path.len() == 1 {
            "__fish_use_subcommand".to_string()
        } else {
            let seen: Vec<String> = spec.path[1..]
                .iter()
                .map(|p| format!("__fish_seen_subcommand_from {p}"))
                .collect();
            let mut expr = seen.join("; and ");
            if !spec.subcommands.is_empty() {
                let child_names: Vec<&str> =
                    spec.subcommands.iter().map(|s| s.name.as_str()).collect();
                let _ = write!(
                    expr,
                    "; and not __fish_seen_subcommand_from {}",
                    child_names.join(" ")
                );
            }
            expr
        };

        for sub in &spec.subcommands {
            let desc = escape_single_quotes(&sub.about);
            let _ = writeln!(
                out,
                "complete -c {bin} -f -n '{cond}' -a '{}' -d '{desc}'",
                sub.name
            );
        }

        let flag_cond = if spec.path.len() == 1 {
            "__fish_use_subcommand".to_string()
        } else {
            spec.path[1..]
                .iter()
                .map(|p| format!("__fish_seen_subcommand_from {p}"))
                .collect::<Vec<_>>()
                .join("; and ")
        };

        for flag in &spec.flags {
            let mut line = format!("complete -c {bin} -n '{flag_cond}'");
            if let Some(s) = flag.short {
                let _ = write!(line, " -s {s}");
            }
            if let Some(ref l) = flag.long {
                let _ = write!(line, " -l {l}");
            }
            if flag.takes_value {
                line.push_str(" -r");
            }
            if !flag.about.is_empty() {
                let desc = escape_single_quotes(&flag.about);
                let _ = write!(line, " -d '{desc}'");
            }
            let _ = writeln!(out, "{line}");
        }

        for sub in &spec.subcommands {
            emit_fish_cmd(bin, sub, out);
        }
    }

    emit_fish_cmd(bin, root, &mut out);
    out
}

fn generate_powershell(root: &CommandSpec) -> String {
    let bin = &root.name;
    let mut all = Vec::new();
    flatten_specs(root, &mut all);

    let mut out = String::new();
    let _ = writeln!(out, "# PowerShell completion for {bin}");
    let _ = writeln!(
        out,
        "Register-ArgumentCompleter -Native -CommandName '{bin}' -ScriptBlock {{"
    );
    let _ = writeln!(
        out,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    );
    let _ = writeln!(out, "    $elements = $commandAst.CommandElements");
    let _ = writeln!(out, "    $cmdPath = '{bin}'");
    let _ = writeln!(out, "    $validTransitions = @{{");

    for spec in &all {
        if spec.subcommands.is_empty() {
            continue;
        }
        let parent_key = spec.path.join(":");
        for sub in &spec.subcommands {
            let _ = writeln!(
                out,
                "        '{parent_key}:{}' = '{parent_key}:{}'",
                sub.name, sub.name
            );
        }
    }

    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    for ($i = 1; $i -lt $elements.Count; $i++) {{");
    let _ = writeln!(out, "        $token = $elements[$i].Extent.Text");
    let _ = writeln!(
        out,
        "        if ($token -eq $wordToComplete -and $i -eq ($elements.Count - 1)) {{ break }}"
    );
    let _ = writeln!(out, "        if ($token.StartsWith('-')) {{ continue }}");
    let _ = writeln!(out, "        $nextKey = \"$cmdPath`:$token\"");
    let _ = writeln!(
        out,
        "        if ($validTransitions.ContainsKey($nextKey)) {{"
    );
    let _ = writeln!(out, "            $cmdPath = $validTransitions[$nextKey]");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    $completions = switch ($cmdPath) {{");

    for spec in &all {
        let key = spec.path.join(":");
        let _ = writeln!(out, "        '{key}' {{");
        for sub in &spec.subcommands {
            let tip = escape_pwsh_single_quotes(if sub.about.is_empty() {
                &sub.name
            } else {
                &sub.about
            });
            let _ = writeln!(
                out,
                "            [System.Management.Automation.CompletionResult]::new('{}', '{}', 'ParameterValue', '{tip}')",
                sub.name, sub.name
            );
        }
        for flag in &spec.flags {
            let tip = escape_pwsh_single_quotes(if flag.about.is_empty() {
                flag.long.as_deref().unwrap_or("flag")
            } else {
                &flag.about
            });
            if let Some(s) = flag.short {
                let _ = writeln!(
                    out,
                    "            [System.Management.Automation.CompletionResult]::new('-{s}', '-{s}', 'ParameterName', '{tip}')"
                );
            }
            if let Some(ref l) = flag.long {
                let _ = writeln!(
                    out,
                    "            [System.Management.Automation.CompletionResult]::new('--{l}', '--{l}', 'ParameterName', '{tip}')"
                );
            }
        }
        let _ = writeln!(out, "        }}");
    }

    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    $completions | Where-Object {{ $_.CompletionText -like \"$wordToComplete*\" }}"
    );
    let _ = writeln!(out, "}}");
    out
}

/// Renders a completion script for the requested shell from a `clap::Command`.
pub fn generate_completions(shell: CompletionShell, cmd: &Command) -> String {
    let spec = collect_spec(cmd, &[]);
    match shell {
        CompletionShell::Bash => generate_bash(&spec),
        CompletionShell::Zsh => generate_zsh(&spec),
        CompletionShell::Fish => generate_fish(&spec),
        CompletionShell::Powershell => generate_powershell(&spec),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;
    use crate::cli::Cli;

    #[test]
    fn generates_non_empty_scripts_for_all_four_shells() {
        let cmd = Cli::command();

        let bash = generate_completions(CompletionShell::Bash, &cmd);
        assert!(bash.contains("_oskit_completions()"));
        assert!(bash.contains("complete -F _oskit_completions"));
        assert!(bash.contains("completions"));
        assert!(bash.contains("rename"));
        assert!(bash.contains("stats"));
        assert!(bash.contains("--home"));

        let zsh = generate_completions(CompletionShell::Zsh, &cmd);
        assert!(zsh.contains("#compdef oskit"));
        assert!(zsh.contains("_describe -t commands 'oskit' items"));
        assert!(zsh.contains("completions:"));
        assert!(zsh.contains("registry:mirror)"));

        let fish = generate_completions(CompletionShell::Fish, &cmd);
        assert!(fish.contains("complete -c oskit"));
        assert!(fish.contains("__fish_use_subcommand"));
        assert!(fish.contains("-a 'completions'"));
        assert!(fish.contains("__fish_seen_subcommand_from registry"));

        let pwsh = generate_completions(CompletionShell::Powershell, &cmd);
        assert!(pwsh.contains("Register-ArgumentCompleter -Native -CommandName 'oskit'"));
        assert!(pwsh.contains("CompletionResult"));
        assert!(pwsh.contains("'oskit:registry:mirror'"));
        assert!(pwsh.contains("'completions'"));
    }

    #[cfg(unix)]
    #[test]
    fn bash_completion_script_passes_syntax_check() {
        use std::io::Write;
        use std::process::{Command as ProcCommand, Stdio};

        let cmd = Cli::command();
        let script = generate_completions(CompletionShell::Bash, &cmd);
        let mut child = ProcCommand::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bash -n");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(script.as_bytes())
            .expect("write script");
        let output = child.wait_with_output().expect("wait bash -n");
        assert!(
            output.status.success(),
            "bash -n failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

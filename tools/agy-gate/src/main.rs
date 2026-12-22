use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("agy-gate {} — usage: agy-gate <hook|triage|focus|dag|z3|tlc|collect-tlc|audit-report|log|self-sync|plugin-verify|plugin-sync|plugin-audit> [args...]", agy_gate::SRC_HASH);
        return ExitCode::from(2);
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let code = match sub {
        "hook" => agy_gate::hook::run_cli(rest),
        "triage" => agy_gate::triage::run_cli(rest),
        "focus" => agy_gate::triage::run_focus_cli(rest),
        "dag" => agy_gate::dag_z3::run_dag_cli(rest),
        "z3" => agy_gate::dag_z3::run_z3_cli(rest),
        "tlc" => agy_gate::formal::run_tlc_cli(rest),
        "collect-tlc" => agy_gate::formal::run_collect_tlc_cli(rest),
        "audit-report" => agy_gate::formal::run_audit_report_cli(rest),
        "log" => agy_gate::plugin_maint::run_log_cli(rest),
        "self-sync" => agy_gate::plugin_maint::run_self_sync_cli(rest),
        "plugin-verify" => agy_gate::plugin_maint::run_plugin_verify_cli(rest),
        "plugin-sync" => agy_gate::plugin_maint::run_plugin_sync_cli(rest),
        "plugin-audit" => agy_gate::plugin_maint::run_plugin_audit_cli(rest),
        "version" | "--version" | "-V" => {
            println!("agy-gate {} ({})", env!("CARGO_PKG_VERSION"), agy_gate::SRC_HASH);
            0
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            2
        }
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

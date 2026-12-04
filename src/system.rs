use std::env;

pub fn get_systemd_unit() -> String {
    let exec_start = match env::current_exe() {
        Ok(path) => {
            let path = path.to_string_lossy();
            let note = if path.contains("/target/") {
                "# This is a cargo build directory: `cargo clean` deletes it and the service stops.\n# Install the binary somewhere stable (e.g. `cargo install --path .`) and point ExecStart there.\n"
            } else {
                ""
            };
            format!("{note}ExecStart={path}")
        }
        Err(_) => "# Ensure this path is correct\nExecStart=/usr/local/bin/ram-sentinel".to_owned(),
    };
    format!(
        r#"[Unit]
Description=RAM Sentinel - OOM Prevention Daemon
Documentation=https://github.com/benedictjohannes/ram-sentinel
After=graphical-session.target
# Stop retrying after 5 failed starts within 5 minutes (e.g. a missing binary) instead of
# looping forever; `systemctl --user status ram-sentinel` then shows the failure.
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
{exec_start}
Restart=on-failure
RestartSec=5s
# ram-sentinel locks its memory (mlockall) so it isn't swapped out when it's needed most.
# This needs the memlock limit to cover its few MB; it logs locked_memory=false otherwise.
# LimitMEMLOCK=64M
# Unprivileged users cannot usually set negative Nice/OOMScore to run with highest priority.
# To properly use these settings, check /etc/security/limits.conf and journalctl logs.
# Nice=-10
# OOMScoreAdjust=-1000

[Install]
WantedBy=default.target
"#
    )
}

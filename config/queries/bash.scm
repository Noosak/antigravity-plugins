; Declarative gate query pack for tree-sitter-bash 0.25 (agy-gate).

((comment) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "shellcheck\\s+disable="))

((command
  name: (command_name) @_cmd) @rule.cg18.sleep_sync
  (#eq? @_cmd "sleep"))

((command
  name: (command_name) @_cmd) @rule.cg18.hil_open
  (#match? @_cmd "(openocd|probe[-_]rs|esptool(\\.py)?|pyocd|pylink|JLink|jlink|libusb|WinUSB|serial\\.Serial|usb\\.core\\.find|hid\\.device)"))

((command
  name: (command_name) @_cmd
  argument: (word) @_arg) @rule.cg18.hil_open
  (#match? @_cmd "^(python3?|py|uv|cargo)$")
  (#match? @_arg "^(openocd|probe[-_]rs|esptool(\\.py)?|pyocd|pylink|JLink)$"))

((word) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((raw_string) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((variable_name) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

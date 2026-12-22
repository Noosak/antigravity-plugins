; Structural and gate query pack for tree-sitter-bash 0.25 (agy-gate).

(function_definition
  name: (word) @callable.name) @callable.def

(command
  name: (command_name) @command.name) @command.expr

((comment) @gag.lint
  (#match? @gag.lint "shellcheck\\s+disable="))

((command
  name: (command_name) @_cmd) @cg18.sleep
  (#match? @_cmd "^sleep$"))

((command
  name: (command_name) @_cmd) @cg18.hil_open
  (#match? @_cmd "(openocd|probe[-_]rs|esptool(\\.py)?|pyocd|pylink|JLink|jlink|libusb|WinUSB|serial\\.Serial|usb\\.core\\.find|hid\\.device)"))

((command
  name: (command_name) @_cmd
  argument: (word) @_arg) @cg18.hil_open
  (#match? @_cmd "^(python3?|py|uv|cargo)$")
  (#match? @_arg "^(openocd|probe[-_]rs|esptool(\\.py)?|pyocd|pylink|JLink)$"))

((word) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((raw_string) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((variable_name) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

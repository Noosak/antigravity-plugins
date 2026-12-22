; Declarative gate query pack for tree-sitter-python 0.25 (agy-gate).

((comment) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "#\\s*(noqa|type:\\s*ignore)"))

(except_clause) @rule.cg09.error_swallow

((call
  function: (identifier) @_fn) @rule.cg10.loop_alloc
  (#eq? @_fn "bytearray"))

((call
  function: (_) @_fn) @rule.cg10.unbounded_spawn
  (#match? @_fn "(^|\\.)Thread$"))

((call
  function: (_) @_fn) @rule.cg18.sleep_sync
  (#match? @_fn "(^time\\.sleep$|\\.sleep$)"))

((attribute) @rule.cg18.hil_open
  (#match? @rule.cg18.hil_open "(serial\\.Serial|usb\\.core\\.find|hid\\.device|pylink\\.JLink)"))

((call
  function: (identifier) @_fn) @rule.cg18.hil_open
  (#match? @_fn "^(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)$"))

((call
  function: (attribute) @_fn) @rule.cg18.hil_open
  (#match? @_fn "(openocd|probe[-_]rs|esptool|pyocd|libusb|WinUSB)"))

((call
  function: (_) @_fn
  arguments: (argument_list (string) @_arg)) @rule.cg18.hil_open
  (#match? @_fn "(subprocess\\.(run|Popen|check_call|check_output)|os\\.system)$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((call
  function: (_) @_fn
  arguments: (argument_list (list (string) @_arg))) @rule.cg18.hil_open
  (#match? @_fn "(subprocess\\.(run|Popen|check_call|check_output)|os\\.system)$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((identifier) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

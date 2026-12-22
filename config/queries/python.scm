; Structural and gate query pack for tree-sitter-python 0.25 (agy-gate).

(function_definition
  name: (identifier) @callable.name) @callable.def

(class_definition
  name: (identifier) @type.name) @type.class

(import_statement
  name: (_) @import.path) @import.stmt

(import_from_statement
  module_name: (_) @import.path) @import.from

(except_clause) @error.except

(call
  function: (_) @call.target) @call.expr

((comment) @gag.lint
  (#match? @gag.lint "#\\s*(noqa|type:\\s*ignore)"))

((call
  function: (_) @_fn) @cg18.sleep
  (#match? @_fn "(^time\\.sleep$|\\.sleep$)"))

((attribute) @cg18.hil_open
  (#match? @cg18.hil_open "(serial\\.Serial|usb\\.core\\.find|hid\\.device|pylink\\.JLink)"))

((call
  function: (identifier) @_fn) @cg18.hil_open
  (#match? @_fn "^(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)$"))

((call
  function: (attribute) @_fn) @cg18.hil_open
  (#match? @_fn "(openocd|probe[-_]rs|esptool|pyocd|libusb|WinUSB)"))

((call
  function: (_) @_fn
  arguments: (argument_list (string) @_arg)) @cg18.hil_open
  (#match? @_fn "(subprocess\\.(run|Popen|check_call|check_output)|os\\.system)$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((call
  function: (_) @_fn
  arguments: (argument_list (list (string) @_arg))) @cg18.hil_open
  (#match? @_fn "(subprocess\\.(run|Popen|check_call|check_output)|os\\.system)$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((identifier) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

; Structural and gate query pack for tree-sitter-cpp 0.23 (agy-gate).

(function_definition
  declarator: (_) @callable.declarator) @callable.def

(class_specifier
  name: (_) @type.name) @type.class

(struct_specifier
  name: (_) @type.name) @type.struct

(enum_specifier
  name: (_) @type.name) @type.enum

(preproc_include
  path: (_) @import.path) @import.stmt

(preproc_ifdef
  name: (identifier) @guard.name) @guard.ifdef

(preproc_if
  condition: (_) @guard.condition) @guard.if

(call_expression
  function: (_) @call.target) @call.expr

((preproc_call) @gag.lint
  (#match? @gag.lint "pragma.*diagnostic.*ignored"))

((comment) @gag.lint
  (#match? @gag.lint "NOLINT"))

((call_expression
  function: (_) @_fn) @cg18.sleep
  (#match? @_fn "^(sleep|usleep|Sleep|nanosleep|std::this_thread::sleep_for|this_thread::sleep_for)$"))

((call_expression
  function: (_) @_fn) @cg18.hil_open
  (#match? @_fn "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB|WinUsb|hid_open|hid_device)"))

((identifier) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string_literal) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

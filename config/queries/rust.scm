; Structural and gate query pack for tree-sitter-rust 0.24 (agy-gate).

(function_item
  name: (identifier) @callable.name) @callable.def

(struct_item
  name: (type_identifier) @type.name) @type.struct

(enum_item
  name: (type_identifier) @type.name) @type.enum

(impl_item
  type: (_) @impl.target) @impl.def

(attribute_item) @attr.item

(use_declaration
  argument: (_) @import.path) @import.stmt

(call_expression
  function: (_) @call.target) @call.expr

((attribute_item) @gag.lint
  (#match? @gag.lint "^#\\[\\s*(allow|expect)\\("))

((inner_attribute_item) @gag.lint
  (#match? @gag.lint "^#!\\[\\s*(allow|expect)\\("))

((call_expression
  function: (_) @_fn) @cg18.sleep
  (#match? @_fn "(^|::)(thread::sleep|tokio::time::sleep)$"))

((call_expression
  function: (_) @_fn) @cg18.hil_open
  (#match? @_fn "(serial[.:]Serial|usb\\.core\\.find|openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB|hid[.:]device)"))

((call_expression
  function: (scoped_identifier) @_fn
  arguments: (arguments (string_literal) @_arg)) @cg18.hil_open
  (#match? @_fn "Command::new$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((identifier) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string_literal) @cg18.hil_lock
  (#match? @cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

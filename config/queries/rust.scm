; Declarative gate query pack for tree-sitter-rust 0.24 (agy-gate).

((call_expression
  function: (scoped_identifier) @_fn) @rule.cg06.task_abort
  (#match? @_fn "(^|::)process::(abort|exit)$"))

((field_declaration
  name: (field_identifier) @_name
  type: (_) @_ty) @rule.cg07.unversioned_dirty
  (#match? @_ty "AtomicBool")
  (#match? @_name "(?i)(dirty|busy)"))

((assignment_expression
  left: (field_expression
    field: (field_identifier) @_f)
  right: (boolean_literal) @_v) @rule.cg07.unversioned_dirty
  (#match? @_f "(?i)^(dirty|is_dirty|busy|is_busy)$")
  (#eq? @_v "false"))

((call_expression
  function: (_) @_fn) @rule.cg07.unversioned_dirty
  (#match? @_fn "(^|::|\\.)([a-zA-Z0-9_]*_)?clear_dirty$"))

((attribute_item) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "^#\\[\\s*(allow|expect)\\("))

((inner_attribute_item) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "^#!\\[\\s*(allow|expect)\\("))

((let_declaration
  value: [(call_expression) (await_expression) (try_expression) (macro_invocation)]) @rule.cg09.error_swallow
  (#match? @rule.cg09.error_swallow "^let\\s+_\\s*(=|:)"))

((call_expression
  function: (field_expression
    field: (field_identifier) @_m)) @rule.cg09.error_swallow
  (#match? @_m "^(ok|unwrap_or_default)$"))

((call_expression
  function: (field_expression
    field: (field_identifier) @_m)) @rule.cg09.panic
  (#match? @_m "^(unwrap|expect)$"))

((macro_invocation
  macro: (_) @_mac) @rule.cg09.panic
  (#match? @_mac "(^|::)(panic|todo|unimplemented)$"))

((call_expression
  function: (scoped_identifier) @_fn) @rule.cg10.loop_alloc
  (#match? @_fn "(^|::)(Vec|String|Box)::new$"))

((macro_invocation
  macro: (_) @_mac) @rule.cg10.loop_alloc
  (#match? @_mac "(^|::)vec$"))

((call_expression
  function: (scoped_identifier) @_fn) @rule.cg10.unbounded_spawn
  (#match? @_fn "(^|::)thread::spawn$"))

((call_expression
  function: (field_expression
    value: (_) @_recv
    field: (field_identifier) @_f)) @rule.cg10.unbounded_spawn
  (#match? @_recv "thread::Builder")
  (#match? @_f "^(spawn|spawn_scoped)$"))

((call_expression
  function: (scoped_identifier) @_fn) @rule.cg11.wall_clock
  (#match? @_fn "(^|::)SystemTime::now$"))

((call_expression
  function: (scoped_identifier) @_fn
  arguments: (arguments (_))) @rule.cg13.short_poll_wait
  (#match? @_fn "(^|::)Duration::from_millis$"))

((call_expression
  function: (_) @_fn) @rule.cg18.sleep_sync
  (#match? @_fn "(^|::)(thread::sleep|tokio::time::sleep)$"))

((call_expression
  function: (field_expression
    field: (field_identifier) @_m)) @rule.cg18.bare_is_err
  (#eq? @_m "is_err"))

((call_expression
  function: (_) @_fn) @rule.cg18.hil_open
  (#match? @_fn "(serial[.:]Serial|usb\\.core\\.find|openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB|hid[.:]device)"))

((call_expression
  function: (scoped_identifier) @_fn
  arguments: (arguments (string_literal) @_arg)) @rule.cg18.hil_open
  (#match? @_fn "Command::new$")
  (#match? @_arg "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB)"))

((identifier) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string_literal) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

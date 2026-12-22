; Declarative gate query pack for tree-sitter-cpp 0.23 (agy-gate).

((call_expression
  function: (identifier) @_fn) @rule.cg06.task_abort
  (#match? @_fn "^(pthread_cancel|TerminateThread)$"))

((call_expression
  function: (identifier) @_fn
  arguments: (argument_list . (_) @_a0)) @rule.cg06.task_abort
  (#eq? @_fn "vTaskDelete")
  (#not-match? @_a0 "^\\s*(NULL|0|nullptr)\\s*$"))

((declaration) @rule.cg07.unversioned_dirty
  (#match? @rule.cg07.unversioned_dirty "(atomic_bool|_Atomic\\s+bool|std::atomic<\\s*bool\\s*>)")
  (#match? @rule.cg07.unversioned_dirty "(?i)(dirty|busy)"))

((field_declaration) @rule.cg07.unversioned_dirty
  (#match? @rule.cg07.unversioned_dirty "(atomic_bool|_Atomic\\s+bool|std::atomic<\\s*bool\\s*>)")
  (#match? @rule.cg07.unversioned_dirty "(?i)(dirty|busy)"))

((assignment_expression
  left: (field_expression
    field: (field_identifier) @_f)
  right: (_) @_v) @rule.cg07.unversioned_dirty
  (#match? @_f "(?i)^(dirty|is_dirty|busy|is_busy)$")
  (#match? @_v "^(false|0)$"))

((call_expression
  function: (_) @_fn) @rule.cg07.unversioned_dirty
  (#match? @_fn "(^|::|\\.)([a-zA-Z0-9_]*_)?clear_dirty$"))

((preproc_call) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "pragma.*diagnostic.*ignored"))

((comment) @rule.cg09.lint_gag
  (#match? @rule.cg09.lint_gag "NOLINT"))

((cast_expression
  type: (type_descriptor) @_ty
  value: (_)) @rule.cg09.error_swallow
  (#match? @_ty "^\\s*void\\s*$"))

((call_expression
  function: (identifier) @_fn) @rule.cg10.loop_alloc
  (#match? @_fn "^(malloc|calloc|realloc|strdup)$"))

(new_expression) @rule.cg10.loop_alloc

((call_expression
  function: (identifier) @_fn) @rule.cg10.unbounded_spawn
  (#match? @_fn "^(pthread_create|xTaskCreate|xTaskCreatePinnedToCore)$"))

((declaration
  type: (_) @_ty) @rule.cg10.unbounded_spawn
  (#match? @_ty "(^|::)thread$"))

((call_expression
  function: (identifier) @_fn) @rule.cg11.wall_clock
  (#eq? @_fn "timespec_get"))

((call_expression
  function: (identifier) @_fn
  arguments: (argument_list . (_) @_a0)) @rule.cg11.wall_clock
  (#eq? @_fn "time")
  (#match? @_a0 "^\\s*(NULL|0|nullptr)\\s*$"))

((call_expression
  function: (identifier) @_wait_fn)
  (#match? @_wait_fn "^(xQueueReceive|xSemaphoreTake|ulTaskNotifyTake|xEventGroupWaitBits|k_sem_take|k_msgq_get)$"))

((call_expression
  function: (identifier) @_to_fn
  arguments: (argument_list (_))) @rule.cg13.short_poll_wait
  (#match? @_to_fn "^(pdMS_TO_TICKS|K_MSEC)$"))

((call_expression
  function: (_) @_fn) @rule.cg18.sleep_sync
  (#match? @_fn "^(sleep|usleep|Sleep|nanosleep|std::this_thread::sleep_for|this_thread::sleep_for)$"))

((call_expression
  function: (_) @_fn) @rule.cg18.hil_open
  (#match? @_fn "(openocd|probe[-_]rs|esptool|pyocd|pylink|JLink|libusb|WinUSB|WinUsb|hid_open|hid_device)"))

((identifier) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

((string_literal) @rule.cg18.hil_lock
  (#match? @rule.cg18.hil_lock "(?i)\\b(hil|bench|hw|target)_[a-z0-9_]*lock\\b"))

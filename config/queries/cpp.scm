; Minimal tree-sitter-cpp 0.23 structural query pack for agy-gate.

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

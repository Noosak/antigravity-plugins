; Minimal tree-sitter-c 0.24 structural query pack for agy-gate.

(function_definition
  declarator: (_) @callable.declarator) @callable.def

(struct_specifier
  name: (type_identifier) @type.name) @type.struct

(enum_specifier
  name: (type_identifier) @type.name) @type.enum

(preproc_include
  path: (_) @import.path) @import.stmt

(preproc_ifdef
  name: (identifier) @guard.name) @guard.ifdef

(preproc_if
  condition: (_) @guard.condition) @guard.if

(preproc_elif
  condition: (_) @guard.condition) @guard.elif

(call_expression
  function: (_) @call.target) @call.expr

; Minimal tree-sitter-python 0.25 structural query pack for agy-gate.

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

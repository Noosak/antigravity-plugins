; Minimal tree-sitter-rust 0.24 structural query pack for agy-gate.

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

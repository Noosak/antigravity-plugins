; Minimal tree-sitter-bash 0.25 structural query pack for agy-gate.

(function_definition
  name: (word) @callable.name) @callable.def

(command
  name: (command_name) @command.name) @command.expr

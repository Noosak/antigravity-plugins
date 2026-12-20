# Antigravity Plugins Superproject (`antigravity-plugins`)

Git superproject pinning the 9 portable `Noosak/*` AI coding agent plugins as
relative-URL Git submodules (`../<name>.git`, `branch = main`). No `plugin.json`
lives at this root so runtimes continue discovering each child plugin bundle.

## Managed Submodules

- `architecture-review` (`Noosak/architecture-review`)
- `formal-verification` (`Noosak/formal-verification`)
- `hardware-pcb-dev` (`Noosak/hardware-pcb-dev`)
- `systems-lang-dev` (`Noosak/systems-lang-dev`)
- `esp-idf-freertos-dev` (`Noosak/esp-idf-freertos-dev`)
- `zephyr-linux-dev` (`Noosak/zephyr-linux-dev`)
- `embedded-debug-re` (`Noosak/embedded-debug-re`)
- `pstack-essentials` (`Noosak/pstack-essentials`)
- `global-skill-router` (`Noosak/global-skill-router`)

Third-party Marketplace plugins and machine-local plugins (such as `gitea-ops`)
remain excluded by the whitelist `.gitignore`.

## Bootstrap on a New Machine

```sh
git clone --recurse-submodules https://github.com/Noosak/antigravity-plugins.git
cd antigravity-plugins
python -B scripts/manage_submodules.py install-hooks
python -B scripts/manage_submodules.py status
```

## Two-Step Update Workflow

1. Edit, run `scripts/verify_plugin.py`, commit, and `git push origin main` inside
   the affected child submodule first.
2. Return to the superproject root and run:
   ```sh
   python -B scripts/manage_submodules.py verify
   python -B scripts/manage_submodules.py sync-pointers
   git commit -m "chore: bump submodule pointers"
   git push origin main
   ```

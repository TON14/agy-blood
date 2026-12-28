# `pkg/ui` & `pkg/tui` Footguns

Companion to `skills/blood-ui-packages/SKILL.md`. On demand: `blood guide ui` or `blood_probe.py --search <term> --scope pkg`.

- **Box defaults:** `ui.Box` `w: .Fill, h: .Hug`; `tui.Box` `width: .Hug, height: .Hug, align: .Stretch`.
- Never cache `StyleId` across frames (`Scene.intern_style` outside `draw`).
- Blend with `Color.over_srgb`/`mix_srgb` (not linear RGB lerp).
- `ui` dep needs `allow_callbacks: ["blood_ui_live_relayout_cb"]`.
- External TUI strings: **`v.text_untrusted`**.
- `v.scope_hovered()` is `false` directly under `keyed`/`indexed` (use `v.is_hovered(v.child_id(k))`).
- Inline closures for `on` callbacks needing services; `w.invalidate()` outside `on`.
- Testing & tokens: `ui.app.Runner.open_headless` / `ui.FakeShell` / `tui.TestApp`; shared `pkg/ui/tokens`.

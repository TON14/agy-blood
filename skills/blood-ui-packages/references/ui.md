# `pkg/ui`, `pkg/tui` & `pkg/terminal` Footguns

Companion to `skills/blood-ui-packages/SKILL.md`. On demand: `blood guide ui` or `blood_probe.py --search <term> --scope pkg`.

- **Manifest deps:** `ui` AND `ui.app` deps **both** require `allow_ffi: true`; `ui` also requires `allow_callbacks: ["blood_ui_live_relayout_cb"]`.
- **Box defaults:** `ui.Box` `w: .Fill, h: .Hug, align: .Start, justify: .Start`; `tui.Box` `width: .Hug, height: .Hug, align: .Stretch, justify: .Start`.
- **Styles & overlays:** inline `v.style(...)` for one use, hoist `let st = v.style(...)` outside loops when reused, and never cache `StyleId` across frames (`Scene.intern_style` outside `draw`). Blend with `Color.over_srgb`/`mix_srgb` (not linear RGB lerp). `pressed_bg` wins when pressed or keyboard-focus-visible (falling back to `hover_bg`). `Style.overlay: true` defaults `blocks_input: true`. `ui.tokens.TextOverflow.FadeEnd { width }` sets `RichLine.fade_width` in raw `Pt64` (`1/64` pt) only on overflow.
- **TUI focus/hover & lists:** `tui.Box.to_scroll`/`to_overlay` drop `hover_background`. `v.scope_hovered()` is `false` directly under `keyed`/`indexed` (use `v.is_hovered(v.child_id(k))`). Virtualize long lists with `tui.VList`.
- **Untrusted text & `pkg/terminal`:** check `terminal.has_term_hazard(s)`, clean via `terminal.sanitize(s)`, render external TUI strings with **`v.text_untrusted`**. Opening `terminal`/`tui` (`tui.open_host`) requires `std.sys.Env`. Call `u.keys_from_start()` before each read and pass `u.present(rev)` byte count to `h.show(mut u, bytes)` every turn.
- **`pkg/gpu` linear handles:** consume every `gpu.{Buffer,Texture,Encoder,RenderPass,ComputePass,CommandBuffer}` (plus `Shader`, `Pipeline`, `ComputePipeline`, `BindGroup`, `BindGroupBuilder`).
- **Callbacks & testing:** inline closures for `on` callbacks needing services; `w.invalidate()` outside `on`. Platform hosts: `ui.ios.Surface<Msg>`, `ui.desktop.Host`, `ui.android`, `ui.web`. Test via `ui.app.Runner.open_headless` / `ui.FakeShell` / `tui.TestApp`; shared `pkg/ui/tokens`.

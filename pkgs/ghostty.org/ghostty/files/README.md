# Sources

Both come from [ghostty-org/ghostty](https://github.com/ghostty-org/ghostty) at tag `v1.4.0`, under its MIT licence
(Copyright (c) 2024 Mitchell Hashimoto, Ghostty contributors):

- `ghostty_*.png`: copied byte for byte from `images/gnome/`, the icons of the Linux app. Only the names are ours.
- `com.mitchellh.ghostty.desktop`: `dist/linux/app.desktop.in` with its placeholders filled in. `DBusActivatable=true` is
  left out, because it needs a D-Bus service file, which reel doesn't install.

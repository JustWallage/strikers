# Installing the macOS build

`strikers-macos-arm64.tar.gz` is for Apple Silicon Macs only. You also need game data from your own copy of Super Mario Strikers; no game assets are included.

## Why macOS blocks it

This build isn't notarized by Apple. When you download a file in a browser, macOS marks it as coming from the internet, and Gatekeeper then refuses to open an un-notarized program with that mark. It shows a message like *"strikers" can't be opened because Apple cannot check it for malicious software*, or says the file is damaged.

The build isn't broken; macOS just doesn't know who made it. You have to clear this once per download.

## Option 1: Download with curl (no block at all)

Files downloaded with `curl` never get the mark:

```bash
cd ~/Downloads
curl -LO https://github.com/JustWallage/strikers/releases/download/macos-build-772c0c3/strikers-macos-arm64.tar.gz
tar -xzf strikers-macos-arm64.tar.gz
```

## Option 2: Remove the mark after a browser download (recommended)

Extract the archive, then run this in Terminal (change the path if you extracted it somewhere else):

```bash
xattr -dr com.apple.quarantine ~/Downloads/strikers-macos-arm64
```

This covers both `strikers` and `strikers-settings.app`.

## Option 3: System Settings

1. Try to open `strikers-settings.app` and let macOS block it.
2. Open **System Settings → Privacy & Security**, scroll down and click **Open Anyway**.
3. Repeat for `strikers`.

On macOS Sequoia and later, right-click → **Open** no longer bypasses this; use one of the options above.

## Running

1. Open `strikers-settings.app` and choose your game disc image (ISO/GCM, CISO or GCZ) or extracted game folder.
2. Launch `strikers`.

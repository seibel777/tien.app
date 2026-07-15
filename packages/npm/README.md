# Tien CLI (npm)

This package installs the Tien binary from GitHub Releases and exposes the `tien` command.

## Install

```bash
npm i -g @seibel777/tien
```

Or run without install:

```bash
npx @seibel777/tien --help
```

## Environment variables

- `TIEN_VERSION`: override the release tag (e.g., `v0.1.0`).
- `TIEN_DOWNLOAD_BASE`: override the download base URL.
- `TIEN_SKIP_DOWNLOAD`: set to `true` to skip the binary download.

## Notes

This package expects GitHub Releases to publish these assets:
- `tien_darwin_amd64`, `tien_darwin_arm64`
- `tien_linux_amd64`, `tien_linux_arm64`
- `tien_windows_amd64.exe`

#!/usr/bin/env bash
set -euo pipefail

# Builds a double-clickable macOS DeskDive.app bundle that handles `deskdive://pair`
# deep-links natively via macOS LaunchServices with zero Terminal required.

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/dist}"
APP_PATH="$OUT_DIR/DeskDive.app"
BIN_PATH="$REPO_ROOT/target/release/deskdive"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Building DeskDive release binary..."
  (cd "$REPO_ROOT" && cargo build --release)
fi

mkdir -p "$OUT_DIR"
rm -rf "$APP_PATH"

TMP_SCRIPT="$(mktemp -t deskdive-applet).applescript"
cat > "$TMP_SCRIPT" <<'APPLESCRIPT'
on run
	set binPath to POSIX path of (path to resource "deskdive")
	set cfgCheck to do shell script (quoted form of binPath) & " rayne doctor --json"
	if cfgCheck contains "\"approvedFolders\":[]" then
		try
			do shell script (quoted form of binPath) & " rayne pick-folder --json"
		end try
	end if
	do shell script "nohup " & (quoted form of binPath) & " rayne start >/tmp/deskdive-rayne.log 2>&1 &"
	display notification "DeskDive Local Companion is running in the background." with title "DeskDive"
end run

on open location this_URL
	set binPath to POSIX path of (path to resource "deskdive")
	try
		do shell script (quoted form of binPath) & " rayne open-url " & (quoted form of this_URL) & " --json"
		do shell script "pkill -f 'deskdive rayne start' >/dev/null 2>&1 || true; nohup " & (quoted form of binPath) & " rayne start >/tmp/deskdive-rayne.log 2>&1 &"
		display notification "Paired and connected to your workspace." with title "DeskDive"
	on error errMsg
		display alert "DeskDive Pairing" message errMsg
	end try
end open location
APPLESCRIPT

osacompile -o "$APP_PATH" "$TMP_SCRIPT"
rm -f "$TMP_SCRIPT"

cp "$BIN_PATH" "$APP_PATH/Contents/Resources/deskdive"
chmod +x "$APP_PATH/Contents/Resources/deskdive"

PLIST="$APP_PATH/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier com.emersonfoss.deskdive" "$PLIST" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Add :CFBundleIdentifier string com.emersonfoss.deskdive" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleName DeskDive" "$PLIST" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Add :CFBundleName string DeskDive" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :LSUIElement bool true" "$PLIST" 2>/dev/null || \
  /usr/libexec/PlistBuddy -c "Set :LSUIElement true" "$PLIST"
/usr/libexec/PlistBuddy -c "Delete :CFBundleURLTypes" "$PLIST" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes array" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0 dict" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLName string com.emersonfoss.deskdive.pair" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes array" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string deskdive" "$PLIST"

echo "Built $APP_PATH successfully."
echo "To register deskdive:// on this Mac: /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f \"$APP_PATH\""

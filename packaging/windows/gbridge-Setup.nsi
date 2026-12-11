; gbridge Windows NSIS Installer v5.0.0 (NFR-PKG-001)
; Bundles gbridge-desktop.exe (Zero-Click Single-Window Phone App Frame),
; gbridge-daemon.exe, gbridge.exe, and WinFsp v2.2 (auto-installed during setup).
; Automatically removes any legacy v4.0 local Windows Android VM (~5 GB) on upgrade.

Unicode True

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "6.5.5"
!endif

!ifndef STAGE_DIR
  !define STAGE_DIR "../../dist/windows-stage"
!endif

!ifndef OUT_FILE
  !define OUT_FILE "../../dist/gbridge-Setup.exe"
!endif

!define PRODUCT_NAME "gbridge"
!define PRODUCT_PUBLISHER "gbridge contributors"
!define PRODUCT_WEB_SITE "https://github.com/fischersase/gbridge"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define APP_ICO "../../desktop-ui/src-tauri/icons/icon.ico"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "${OUT_FILE}"
; SEC-09: Install binaries into Administrator-protected Program Files (never user-writable %LOCALAPPDATA%!)
InstallDir "$PROGRAMFILES64\${PRODUCT_NAME}"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!include "MUI2.nsh"

!define MUI_ICON "${APP_ICO}"
!define MUI_UNICON "${APP_ICO}"
!define MUI_ABORTWARNING
; Launch gbridge-desktop.exe UNELEVATED via explorer.exe so WinFsp mounts drive P: inside the
; normal user desktop MS-DOS Device Namespace (visible in Windows Explorer under "Dieser PC"!).
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchUnelevatedDesktopApp
!define MUI_FINISHPAGE_RUN_TEXT "gbridge starten"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "German"
!insertmacro MUI_LANGUAGE "English"

Function LaunchUnelevatedDesktopApp
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\gbridge-desktop.exe"'
FunctionEnd

Section "gbridge Phone Apps & Pixel Drive" SecMain
  SectionIn RO

  ; Stop running desktop app, daemon, and any legacy v3/v4 scrcpy/adb/Android VM processes
  IfFileExists "$INSTDIR\runtime\scrcpy\adb.exe" 0 +3
    nsExec::ExecToLog '"$INSTDIR\runtime\scrcpy\adb.exe" -s emulator-5556 emu kill'
    nsExec::ExecToLog '"$INSTDIR\runtime\scrcpy\adb.exe" kill-server'
  nsExec::ExecToLog 'taskkill /IM gbridge-desktop.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM gbridge-daemon.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM gbridge.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM emulator.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM qemu-system-x86_64.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM scrcpy.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM adb.exe /T /F'
  Sleep 900

  ; Automatically purge legacy v4.0 local Windows Android VM (~5 GB), old scrcpy/adb runtime,
  ; and any legacy pre-v6.0 user-writable %LOCALAPPDATA%\Programs\gbridge installation (SEC-09)
  RMDir /r "$INSTDIR\runtime\scrcpy"
  RMDir /r "$LOCALAPPDATA\Programs\${PRODUCT_NAME}"
  DeleteRegKey HKCU "${UNINST_KEY}"
  RMDir /r "$LOCALAPPDATA\gbridge\android-runtime"
  RMDir /r "$LOCALAPPDATA\gbridge\apk-cache"

  SetOverwrite on
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}/gbridge-desktop.exe"
  File "${STAGE_DIR}/gbridge.exe"
  File "${STAGE_DIR}/gbridge-daemon.exe"

  SetOverwrite try
  SetOutPath "$INSTDIR\runtime"
  File /r "${STAGE_DIR}/runtime/*"
  SetOverwrite on
  SetOutPath "$INSTDIR"

  ; Automatically install bundled WinFsp driver silently if not already installed on this PC
  IfFileExists "$INSTDIR\runtime\winfsp.msi" 0 skip_winfsp
    IfFileExists "$PROGRAMFILES64\WinFsp\bin\winfsp-x64.dll" skip_winfsp 0
    IfFileExists "$PROGRAMFILES\WinFsp\bin\winfsp-x64.dll" skip_winfsp 0
    IfFileExists "$PROGRAMFILES32\WinFsp\bin\winfsp-x64.dll" skip_winfsp 0
      nsExec::ExecToLog 'msiexec.exe /i "$INSTDIR\runtime\winfsp.msi" /qn /norestart'
  skip_winfsp:

  ; Write uninstaller, Add/Remove Programs metadata (HKLM), and background tray autostart
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\gbridge-desktop.exe,0"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  WriteRegStr HKCU "${RUN_KEY}" "${PRODUCT_NAME}" '"$INSTDIR\gbridge-desktop.exe" --background'

  ; Start Menu & Desktop shortcuts
  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\gbridge.lnk" "$INSTDIR\gbridge-desktop.exe" "" "$INSTDIR\gbridge-desktop.exe" 0
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall gbridge.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\gbridge.lnk" "$INSTDIR\gbridge-desktop.exe" "" "$INSTDIR\gbridge-desktop.exe" 0
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /IM gbridge-desktop.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM gbridge-daemon.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM gbridge.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM emulator.exe /T /F'
  nsExec::ExecToLog 'taskkill /IM qemu-system-x86_64.exe /T /F'
  Sleep 800

  DeleteRegValue HKCU "${RUN_KEY}" "${PRODUCT_NAME}"

  Delete "$DESKTOP\gbridge.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\gbridge.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall gbridge.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT_NAME}"

  RMDir /r "$LOCALAPPDATA\gbridge\android-runtime"
  RMDir /r "$LOCALAPPDATA\gbridge\apk-cache"
  RMDir /r "$INSTDIR\runtime"
  Delete "$INSTDIR\gbridge-desktop.exe"
  Delete "$INSTDIR\gbridge.exe"
  Delete "$INSTDIR\gbridge-daemon.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd

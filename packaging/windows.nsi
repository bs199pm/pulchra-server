Unicode true
RequestExecutionLevel user
Name "Pulchra Server"
Icon "pulchra.ico"
UninstallIcon "pulchra.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "CompanyName" "Pulchra Project"
VIAddVersionKey "ProductName" "Pulchra Server"
VIAddVersionKey "FileDescription" "Pulchra Server Installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Pulchra Server contributors"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\PulchraServer"
SetCompressor zlib
SetDateSave off
AutoCloseWindow true
ShowInstDetails nevershow
!define APPKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\PulchraServer"
!define RUNKEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define PS "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
!include "LogicLib.nsh"
!include "x64.nsh"

!macro Lifecycle action
  nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\local-server.ps1" ${action}'
  Pop $0
  Pop $1
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Pulchra Server ${action} failed.$\r$\n$1" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

!macro UpdateTask action
  nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\update-server.ps1" ${action}'
  Pop $0
  Pop $1
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Pulchra Server automatic updates could not be configured.$\r$\n$1" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

!macro SingleInstance
  System::Call 'kernel32::CreateMutexW(p 0,i 0,w "Local\PulchraServerSetup") p.r0 ?e'
  Pop $1
  ${If} $1 = 183
    SetErrorLevel 1
    Abort
  ${EndIf}
!macroend

Function .onInit
  !insertmacro SingleInstance
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Pulchra Server requires 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro SingleInstance
  MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "Permanently uninstall Pulchra Server and erase its accounts, messages, files, database and configuration on this computer?" /SD IDYES IDYES proceed
  Abort
  proceed:
FunctionEnd

Section
  SetRegView 64
  StrCpy $INSTDIR "$LOCALAPPDATA\PulchraServer"
  IfFileExists "$INSTDIR\installer-v1" upgrade
  IfFileExists "$INSTDIR\*.*" collision fresh
  collision:
    MessageBox MB_ICONSTOP "An existing folder occupies the installation location." /SD IDOK
    Abort
  upgrade:
    !insertmacro Lifecycle Stop
  fresh:
  SetOutPath "$INSTDIR"
  FileOpen $0 "$INSTDIR\installer-v1" w
  FileWrite $0 "Pulchra Server Windows installer v1"
  FileClose $0
  File /r "${PAYLOAD}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${APPKEY}" "DisplayName" "Pulchra Server ${VERSION}"
  WriteRegStr HKCU "${APPKEY}" "Publisher" "Pulchra Project"
  WriteRegStr HKCU "${APPKEY}" "DisplayIcon" '"$INSTDIR\Uninstall.exe",0'
  WriteRegDWORD HKCU "${APPKEY}" "EstimatedSize" ${PAYLOAD_KIB}
  WriteRegStr HKCU "${APPKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${APPKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${APPKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  !insertmacro Lifecycle Start
  FileOpen $0 "$INSTDIR\installed-version" w
  FileWrite $0 "${VERSION}"
  FileClose $0
  !insertmacro UpdateTask Register
  WriteRegStr HKCU "${RUNKEY}" "PulchraServer" '"${PS}" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$INSTDIR\local-server.ps1" Start'
  CreateShortcut "$SMPROGRAMS\Pulchra Server address.lnk" "$INSTDIR\Server address.txt"
SectionEnd

Section "Uninstall"
  SetRegView 64
  StrCpy $INSTDIR "$LOCALAPPDATA\PulchraServer"
  IfFileExists "$INSTDIR\installer-v1" +2
  Abort
  !insertmacro UpdateTask Unregister
  !insertmacro Lifecycle Erase
  DeleteRegValue HKCU "${RUNKEY}" "PulchraServer"
  Delete "$SMPROGRAMS\Pulchra Server address.lnk"
  !include "${REMOVALS}"
  Delete "$INSTDIR\Server address.txt"
  Delete "$INSTDIR\lifecycle.lock"
  Delete "$INSTDIR\update.lock"
  Delete "$INSTDIR\update.log"
  Delete "$INSTDIR\update-download.exe"
  Delete "$INSTDIR\installed-version"
  Delete "$INSTDIR\installer-v1"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${APPKEY}"
SectionEnd



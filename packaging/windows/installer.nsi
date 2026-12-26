; makensis -DVERSION=1.2.3 -DFILES=<directory> -DOUT=<file> installer.nsi
; FILES has plymesh-client.exe, wintun.dll and the licenses.
Unicode true
!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh

!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\Plymesh"

Name "Plymesh"
OutFile "${OUT}"
; The program chooses the same directory. Only administrators can write there.
InstallDir "$PROGRAMFILES64\Plymesh"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
BrandingText "Plymesh ${VERSION}"
VIProductVersion "${NUMBERS}.0"
VIAddVersionKey ProductName "Plymesh"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey FileDescription "Plymesh"
VIAddVersionKey LegalCopyright "MIT"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_TITLE "$(DoneTitle)"
!define MUI_FINISHPAGE_TEXT "$(Done)"
!define MUI_FINISHPAGE_LINK "$(Help)"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/plymesh/plymesh/blob/main/docs/app/client.md"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

LangString DoneTitle ${LANG_ENGLISH} "Plymesh runs"
LangString DoneTitle ${LANG_SIMPCHINESE} "Plymesh 已经运行"
LangString Done ${LANG_ENGLISH} "It starts together with Windows. Open a new terminal and use the command plymesh-client, for example:$\r$\n$\r$\nplymesh-client network create home$\r$\nplymesh-client network join <code>"
LangString Done ${LANG_SIMPCHINESE} "它会随 Windows 启动。请打开一个新的终端，使用命令 plymesh-client，例如：$\r$\n$\r$\nplymesh-client network create home$\r$\nplymesh-client network join <邀请码>"
LangString Help ${LANG_ENGLISH} "How to use it"
LangString Help ${LANG_SIMPCHINESE} "使用说明"
LangString Wrong ${LANG_ENGLISH} "This version is for Windows 10 and 11 with an x64 processor."
LangString Wrong ${LANG_SIMPCHINESE} "这个版本用于 x64 处理器的 Windows 10 和 11。"
LangString Failed ${LANG_ENGLISH} "The service cannot be installed. The details say why."
LangString Failed ${LANG_SIMPCHINESE} "无法安装服务，原因见详细信息。"
LangString Data ${LANG_ENGLISH} "Also delete the key of this computer and its networks? They are needed if you install Plymesh again and want to stay in the same networks."
LangString Data ${LANG_SIMPCHINESE} "同时删除本机的密钥和网络吗？以后重新安装 Plymesh，并且想留在原来的网络中时，还需要它们。"

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_ICONSTOP "$(Wrong)" /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section
  ; Not in a temporary directory, where others could replace the files before they are used. The
  ; program copies itself to where it belongs, also if the old one is running.
  SetOutPath "$INSTDIR\setup"
  File "${FILES}\plymesh-client.exe"
  File "${FILES}\wintun.dll"
  nsExec::ExecToLog '"$INSTDIR\setup\plymesh-client.exe" service install'
  Pop $0
  SetOutPath "$INSTDIR"
  RMDir /r "$INSTDIR\setup"
  File "${FILES}\LICENSE.txt"
  File "${FILES}\THIRD-PARTY-LICENSES.txt"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINSTALL}" DisplayName "Plymesh"
  WriteRegStr HKLM "${UNINSTALL}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL}" Publisher "Plymesh"
  WriteRegStr HKLM "${UNINSTALL}" URLInfoAbout "https://github.com/plymesh/plymesh"
  WriteRegStr HKLM "${UNINSTALL}" InstallLocation "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL}" DisplayIcon "$INSTDIR\plymesh-client.exe"
  WriteRegStr HKLM "${UNINSTALL}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL}" QuietUninstallString '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL}" EstimatedSize 14000
  WriteRegDWORD HKLM "${UNINSTALL}" NoModify 1
  WriteRegDWORD HKLM "${UNINSTALL}" NoRepair 1
  ${If} $0 != 0
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "$(Failed)" /SD IDOK
    Abort "$(Failed)"
  ${EndIf}
SectionEnd

Section Uninstall
  ; It fails if there is no service any more, which is fine.
  nsExec::ExecToLog '"$INSTDIR\plymesh-client.exe" service uninstall'
  Pop $0
  Delete /REBOOTOK "$INSTDIR\plymesh-client.exe"
  Delete /REBOOTOK "$INSTDIR\plymesh-client.old"
  Delete /REBOOTOK "$INSTDIR\wintun.dll"
  Delete /REBOOTOK "$INSTDIR\wintun.old"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-LICENSES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\run"
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(Data)" /SD IDNO IDNO keep
    RMDir /r "$INSTDIR\data"
  keep:
  SetOutPath "$TEMP"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL}"
SectionEnd

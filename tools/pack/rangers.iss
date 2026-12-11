; Rangers Windows 安装包 (Inno Setup 6) —— 由 tools/pack/build_win.py 调用
; 编译:  ISCC.exe /DMyAppVersion=0.1.0 tools\pack\rangers.iss
;
; 设计要点:
; * 默认装到 %LOCALAPPDATA%\Rangers —— 普通用户权限即可, 目录可写
;   (工作区/项目/内置浏览器都要写, 所以不装 Program Files);
; * 全部内容是相对路径, 装完直接能用, 卸载只删安装目录; 用户数据是否保留由用户选;
; * 捆绑整个 dist\Rangers (含 _internal 与 browsers 内核), 不需要用户装 Python/浏览器。

#define MyAppName "Rangers"
#define MyAppPublisher "Rangers"
#define MyAppExeName "Rangers.exe"
#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif
; 默认按"从本文件位置"的相对路径找产物 (build_win.py 会传绝对路径覆盖)
#ifndef DistDir
  #define DistDir "..\..\dist\Rangers"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist\installer"
#endif

[Setup]
AppId={{7C4A9E31-5B7E-4C2B-9A6D-1F3B0C7D5E20}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir={#OutDir}
OutputBaseFilename=Rangers-{#MyAppVersion}-win64-setup
Compression=lzma2/max
SolidCompression=yes
LZMANumBlockThreads=4
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#MyAppName} 渗透测试平台
AllowNoIcons=yes
; 大文件 (内置浏览器内核 ~430MB): 提示磁盘空间
ExtraDiskSpaceRequired=0
SetupLogging=yes
CloseApplications=yes
RestartApplications=no

[Languages]
; 简体中文用官方仓库里的 isl (Inno Setup 自带只到英/日/韩等, 没带中文);
; 双文件写法 = 以 Default.isl 打底, 缺失的条目自动回落英文, 不会因版本差异编译失败
Name: "chinese"; MessagesFile: "compiler:Default.isl,ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务:"; Flags: checkedonce
; 卸载默认**保留数据** (项目/工作区/设置): 静默安装时任务默认不勾选, 所以这里做成
; "勾了才删"的显式选项 —— 数据丢失不可恢复, 宁可留着让用户自己删。
Name: "wipedata"; Description: "卸载时删除我的数据 (项目/工作区/设置, 不可恢复)"; GroupDescription: "卸载选项:"; Flags: unchecked

[Files]
; 整个免安装目录 (Rangers.exe + rangers-cli.exe + _internal + browsers + 资源 + 空数据目录)
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\{#MyAppName} 命令行"; Filename: "{app}\rangers-cli.exe"; WorkingDir: "{app}"
Name: "{group}\使用说明"; Filename: "{app}\使用说明.txt"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "现在启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\使用说明.txt"; Description: "查看使用说明"; Flags: shellexec nowait postinstall skipifsilent unchecked

[UninstallDelete]
; 只有在安装时/卸载前显式勾选了 wipedata 才清用户数据; 默认保留 (数据丢了没法恢复)。
; 说明: 安装时装进去的程序文件 Inno 自己会清, 这里只管"应用运行中产生"的目录。
Type: filesandordirs; Name: "{app}\logs"; Tasks: wipedata
Type: filesandordirs; Name: "{app}\workspace"; Tasks: wipedata
Type: filesandordirs; Name: "{app}\projects"; Tasks: wipedata
Type: filesandordirs; Name: "{app}\rangers-home"; Tasks: wipedata

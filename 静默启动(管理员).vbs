Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
ps1 = dir & "\Startup-Panel.ps1"
If Not fso.FileExists(ps1) Then
  MsgBox "Startup-Panel.ps1 not found.", 16, "Startup Audit"
  WScript.Quit 1
End If
CreateObject("Shell.Application").ShellExecute "powershell.exe", "-STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", dir, "runas", 0

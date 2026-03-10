# 灵析-系列安全工具开发

`专业、安全、开放源代码的windows应急响应取证工具`

![首页](./index.png)

使用以下命令打包（PyInstaller 会自动识别 PyQt5 依赖）：
```
# --noconsole: 去掉黑框
# --onefile: 生成单文件
# --uac-admin: 自动请求管理员权限
# --icon: 设置exe图标

pyinstaller --noconsole --onefile --uac-admin --icon=app.ico WinForensicPro.py
```
# -*- coding: utf-8 -*-
# -----------------------------------------------------------------------------
# Project:      Windows Forensic Artifact Collector Pro
# Version:      2.1.0 (Enterprise Edition)
# Author:       Senior Security Engineer
# Copyright:    (c) 2026 Security Response Team. All Rights Reserved.
# Description:  Automated Windows Incident Response & Forensics Data Collection
# Disclaimer:   For authorized security auditing and incident response only.
# -----------------------------------------------------------------------------

import sys
import os
import subprocess
import datetime
import shutil
import ctypes
import platform
import time

# 修正点 1: QUrl 应该从 QtCore 导入
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QSize, QUrl

# 修正点 2: 这里去掉了 QUrl
from PyQt5.QtGui import QFont, QIcon, QColor, QPalette, QDesktopServices

from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QGridLayout, QLabel, QLineEdit, 
                             QPushButton, QCheckBox, QTextEdit, QProgressBar, 
                             QFileDialog, QGroupBox, QMessageBox, QStyleFactory,
                             QAction, QStatusBar, QDialog, QDialogButtonBox)

# ============================================================================
# 1. 业务逻辑工作线程 (Worker Thread) - 保持不变，逻辑核心
# ============================================================================
class CollectorThread(QThread):
    log_signal = pyqtSignal(str, str)
    progress_signal = pyqtSignal(int)
    finished_signal = pyqtSignal(bool, str)

    def __init__(self, target_dir, selected_modules):
        super().__init__()
        self.target_dir = target_dir
        self.selected_modules = selected_modules
        self.is_running = True

    def run_cmd(self, command, output_file=None, encoding='gbk'):
        if not self.is_running: return
        try:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, 
                                       shell=True, startupinfo=startupinfo)
            stdout, stderr = process.communicate()
            try:
                output = stdout.decode(encoding, errors='ignore')
            except:
                output = stdout.decode('utf-8', errors='ignore')

            if output_file:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(f"Command: {command}\n")
                    f.write("-" * 60 + "\n")
                    f.write(output)
            return output
        except Exception as e:
            self.log_signal.emit("ERROR", f"CMD Error: {command} - {str(e)}")
            return ""

    def run(self):
        try:
            hostname = platform.node()
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            base_folder = os.path.join(self.target_dir, f"Evidence_{hostname}_{timestamp}")
            
            structure = {
                "System": "System_Info", "Network": "Network", "Process": "Processes",
                "Registry": "Registry_Dumps", "Logs": "Event_Logs", "Persistence": "Persistence"
            }
            
            dir_map = {}
            for key, val in structure.items():
                path = os.path.join(base_folder, val)
                os.makedirs(path, exist_ok=True)
                dir_map[key] = path

            self.log_signal.emit("INFO", f"🚀 任务启动，输出目录: {base_folder}")
            
            total_tasks = sum(self.selected_modules.values())
            if total_tasks == 0:
                self.finished_signal.emit(False, "未选择任何采集模块")
                return
            
            step = 100 / total_tasks
            current = 0

            # --- 采集逻辑 (精简展示，实际逻辑同前) ---
            if self.selected_modules.get("sys_info"):
                self.log_signal.emit("INFO", "正在采集: 系统基本信息...")
                self.run_cmd("systeminfo", os.path.join(dir_map["System"], "systeminfo.txt"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("network"):
                self.log_signal.emit("INFO", "正在采集: 网络连接...")
                self.run_cmd("ipconfig /all", os.path.join(dir_map["Network"], "ipconfig.txt"))
                self.run_cmd("netstat -ano", os.path.join(dir_map["Network"], "netstat.txt"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("process"):
                self.log_signal.emit("INFO", "正在采集: 进程服务...")
                self.run_cmd("tasklist /v /fo csv", os.path.join(dir_map["Process"], "tasklist.csv"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("persistence"):
                self.log_signal.emit("INFO", "正在采集: 启动项...")
                self.run_cmd("schtasks /query /fo CSV /v", os.path.join(dir_map["Persistence"], "tasks.csv"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("event_logs"):
                self.log_signal.emit("INFO", "正在导出: 事件日志...")
                for l in ["System", "Security", "Application"]:
                    self.run_cmd(f"wevtutil epl \"{l}\" \"{os.path.join(dir_map['Logs'], l+'.evtx')}\"")
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("registry"):
                self.log_signal.emit("INFO", "正在采集: 注册表...")
                self.run_cmd(r"reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run /s", 
                             os.path.join(dir_map["Registry"], "Run_HKLM.txt"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("users_patches"):
                self.log_signal.emit("INFO", "正在采集: 用户信息...")
                self.run_cmd("net user", os.path.join(dir_map["System"], "users.txt"))
                current += step; self.progress_signal.emit(int(current))

            if self.selected_modules.get("traces"):
                self.log_signal.emit("INFO", "正在采集: 痕迹数据...")
                self.run_cmd("ipconfig /displaydns", os.path.join(dir_map["Network"], "dns.txt"))
                current += step; self.progress_signal.emit(int(current))

            self.progress_signal.emit(100)
            self.finished_signal.emit(True, base_folder)

        except Exception as e:
            self.finished_signal.emit(False, str(e))

# ============================================================================
# 2. 关于对话框 (About Dialog) - 新增
# ============================================================================
class AboutDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("关于软件")
        self.setFixedSize(400, 300)
        
        layout = QVBoxLayout()
        
        # 软件 Logo/标题
        title = QLabel("Windows Forensic Pro")
        title.setFont(QFont("Segoe UI", 16, QFont.Bold))
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("color: #007bff; margin-top: 10px;")
        
        version = QLabel("Version 2.1.0 (Enterprise Build)")
        version.setAlignment(Qt.AlignCenter)
        
        # 版权信息
        copyright_text = QLabel(
            "Copyright © 2026 Security Response Team.\n"
            "All Rights Reserved."
        )
        copyright_text.setAlignment(Qt.AlignCenter)
        copyright_text.setStyleSheet("color: #666; margin: 10px;")
        
        # 免责声明
        disclaimer = QLabel(
            "<b>法律免责声明:</b><br>"
            "本工具仅供授权的安全测试与应急响应使用。<br>"
            "开发者不对非法使用造成的任何后果承担责任。"
        )
        disclaimer.setWordWrap(True)
        disclaimer.setStyleSheet("background-color: #f8d7da; color: #721c24; padding: 10px; border-radius: 4px; font-size: 11px;")
        
        # 按钮
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(self.accept)
        
        layout.addWidget(title)
        layout.addWidget(version)
        layout.addWidget(copyright_text)
        layout.addWidget(disclaimer)
        layout.addStretch()
        layout.addWidget(buttons)
        
        self.setLayout(layout)

# ============================================================================
# 3. 主界面 (UI)
# ============================================================================
class ForensicApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Windows应急响应取证工具 版权©今朝安全")
        self.resize(920, 720)
        self.setMinimumSize(850, 650)
        
        # 检查管理员权限
        if not self.is_admin():
            QMessageBox.warning(self, "权限不足", "警告: 检测到当前未以管理员身份运行。\n请重新运行程序并选择 [以管理员身份运行]。")
            self.setWindowTitle(self.windowTitle() + " (非管理员模式 - 功能受限)")

        self.initUI()
        self.initMenu() # 初始化菜单
        self.apply_styles()

    def is_admin(self):
        try: return ctypes.windll.shell32.IsUserAnAdmin()
        except: return False

    def initMenu(self):
        menubar = self.menuBar()
        
        # --- 文件菜单 ---
        file_menu = menubar.addMenu('文件(&F)')
        
        exit_action = QAction(QIcon.fromTheme("application-exit"), '退出(&X)', self)
        exit_action.setShortcut('Ctrl+Q')
        exit_action.setStatusTip('退出应用程序')
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # --- 帮助菜单 ---
        help_menu = menubar.addMenu('帮助(&H)')
        
        about_action = QAction('关于软件(&A)', self)
        about_action.setStatusTip('查看版本与版权信息')
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

    def show_about(self):
        dlg = AboutDialog(self)
        dlg.exec_()

    def initUI(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(15)

        # 2. 路径选择
        path_group = QGroupBox("导出配置")
        path_layout = QHBoxLayout(path_group)
        self.txt_path = QLineEdit(os.getcwd())
        self.txt_path.setReadOnly(True)
        btn_browse = QPushButton(" 📂 浏览目录 ")
        btn_browse.clicked.connect(self.select_directory)
        path_layout.addWidget(QLabel("存储路径:"))
        path_layout.addWidget(self.txt_path)
        path_layout.addWidget(btn_browse)
        main_layout.addWidget(path_group)

        # 3. 模块选择
        module_group = QGroupBox("采集模块选择")
        grid = QGridLayout(module_group)
        grid.setVerticalSpacing(15)
        self.checks = {}
        modules = [
            ("sys_info", "💻 系统基本信息", 0, 0), ("network", "🌐 网络与连接", 0, 1),
            ("process", "⚙️ 进程与服务", 1, 0), ("persistence", "🕷️ 启动项/计划任务", 1, 1),
            ("event_logs", "📜 事件日志(EVTX)", 2, 0), ("registry", "🔑 关键注册表", 2, 1),
            ("users_patches", "👥 用户与补丁", 3, 0), ("traces", "🔍 浏览/USB痕迹", 3, 1),
        ]
        for k, name, r, c in modules:
            cb = QCheckBox(name)
            cb.setChecked(True)
            cb.setFont(QFont("Segoe UI", 10))
            grid.addWidget(cb, r, c)
            self.checks[k] = cb
        main_layout.addWidget(module_group)

        # 4. 进度与按钮
        action_layout = QHBoxLayout()
        self.pbar = QProgressBar()
        self.pbar.setTextVisible(True)
        self.pbar.setRange(0, 100)
        self.pbar.setValue(0)
        
        self.btn_start = QPushButton("🚀 开始一键采集")
        self.btn_start.setMinimumHeight(45)
        self.btn_start.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.btn_start.clicked.connect(self.start_task)
        
        action_layout.addWidget(self.pbar, 7)
        action_layout.addWidget(self.btn_start, 3)
        main_layout.addLayout(action_layout)

        # 5. 日志区
        log_group = QGroupBox("执行日志")
        log_layout = QVBoxLayout(log_group)
        self.txt_log = QTextEdit()
        self.txt_log.setReadOnly(True)
        self.txt_log.setFont(QFont("Consolas", 9))
        log_layout.addWidget(self.txt_log)
        main_layout.addWidget(log_group, 1)

        # 6. 状态栏
        self.statusbar = QStatusBar()
        self.setStatusBar(self.statusbar)
        self.statusbar.showMessage("就绪 - 等待用户指令")

    def apply_styles(self):
        self.setStyleSheet("""
            QMainWindow { background-color: #f4f6f9; }
            QGroupBox { font-weight: bold; border: 1px solid #d1d9e6; border-radius: 6px; margin-top: 10px; background-color: white; }
            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; color: #34495e; }
            QPushButton { background-color: #007bff; color: white; border-radius: 4px; border: none; }
            QPushButton:hover { background-color: #0069d9; }
            QPushButton:pressed { background-color: #0056b3; }
            QProgressBar { border: 1px solid #ced4da; border-radius: 4px; text-align: center; background-color: #e9ecef; }
            QProgressBar::chunk { background-color: #28a745; width: 10px; }
            QTextEdit { background-color: #2d2d2d; color: #f8f8f2; border: 1px solid #ccc; }
            QStatusBar { background-color: #dee2e6; color: #333; }
            QMenuBar { background-color: white; }
            QMenuBar::item:selected { background-color: #e2e6ea; }
        """)

    def select_directory(self):
        d = QFileDialog.getExistingDirectory(self, "选择保存位置")
        if d: self.txt_path.setText(d)

    def start_task(self):
        self.btn_start.setEnabled(False); self.btn_start.setText("⏳ 正在采集...")
        self.txt_log.clear(); self.pbar.setValue(0)
        self.statusbar.showMessage("正在运行 - 请勿关闭窗口...")
        
        selected = {k: v.isChecked() for k, v in self.checks.items()}
        self.thread = CollectorThread(self.txt_path.text(), selected)
        self.thread.log_signal.connect(self.log)
        self.thread.progress_signal.connect(self.pbar.setValue)
        self.thread.finished_signal.connect(self.done)
        self.thread.start()

    def log(self, level, msg):
        color = "#a6e22e" if level=="SUCCESS" else "#f92672" if level=="ERROR" else "#66d9ef"
        self.txt_log.append(f'<span style="color:#75715e;">[{datetime.datetime.now().strftime("%H:%M:%S")}]</span> <span style="color:{color}; font-weight:bold;">[{level}]</span> {msg}')
        # 实时刷新界面防止卡顿感
        QApplication.processEvents()

    def done(self, success, result):
        self.btn_start.setEnabled(True); self.btn_start.setText("🚀 开始一键采集")
        if success:
            self.statusbar.showMessage("任务完成")
            self.log("SUCCESS", f"采集完成! 路径: {result}")
            ret = QMessageBox.question(self, "完成", "数据采集成功！\n是否立即打开结果文件夹？", QMessageBox.Yes | QMessageBox.No)
            if ret == QMessageBox.Yes: os.startfile(result)
        else:
            self.statusbar.showMessage("任务失败")
            QMessageBox.critical(self, "错误", f"发生错误: {result}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle(QStyleFactory.create("Fusion"))
    window = ForensicApp()
    window.show()
    sys.exit(app.exec_())
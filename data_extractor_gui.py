#!/usr/bin/env python3
"""
DataExtractorGUI - 进阶版
- 多标签工作台（文本提取 / API审计辅助 / RSA弱密钥分析 / Hash工具）
- 面向 CTF 与数据安全分析流程
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk


class DataExtractorGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("DataExtractorGUI Pro · 数据安全分析工作台")
        self.root.geometry("1100x760")
        self.root.minsize(980, 680)

        self.set_icon()

        self.config = self.load_config()
        self.patterns = self.config["patterns"]

        self.scan_results = {}
        self.is_scanning = False

        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure("Header.TLabel", font=("微软雅黑", 15, "bold"))

        self.build_layout()

    # -------------------- 基础能力 --------------------
    def get_resource_path(self, filename: str) -> str:
        try:
            base_path = sys._MEIPASS
        except Exception:
            base_path = os.path.abspath(".")
        return os.path.join(base_path, filename)

    def set_icon(self):
        icon_paths = [
            "app.ico",
            os.path.join(os.path.dirname(__file__), "app.ico"),
            self.get_resource_path("app.ico"),
        ]
        for icon_path in icon_paths:
            try:
                if os.path.exists(icon_path):
                    self.root.iconbitmap(icon_path)
                    break
            except Exception:
                continue

    def load_config(self):
        default_config = {
            "patterns": {
                "phone": {
                    "pattern": r"(?<!\d)1[3-9]\d{9}(?!\d)",
                    "description": "手机号",
                    "icon": "📱",
                },
                "id_card": {
                    "pattern": r"(?<!\d)\d{17}[\dXx](?!\d)",
                    "description": "身份证号",
                    "icon": "🆔",
                },
                "email": {
                    "pattern": r"(?<!\w)[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?!\w)",
                    "description": "邮箱地址",
                    "icon": "📧",
                },
                "ipv4": {
                    "pattern": r"(?<!\d)(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?!\d)",
                    "description": "IPv4地址",
                    "icon": "🌐",
                },
                "username": {
                    "pattern": r"(?<!\w)[a-zA-Z0-9_]{4,20}(?!\w)",
                    "description": "用户名",
                    "icon": "👤",
                },
                "url": {
                    "pattern": r"https?://[^\s<>\"{}|\\^`\[\]]+",
                    "description": "URL链接",
                    "icon": "🔗",
                },
                "mac_address": {
                    "pattern": r"(?<!\w)(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}(?!\w)",
                    "description": "MAC地址",
                    "icon": "🔌",
                },
                "date_ymd": {
                    "pattern": r"(?<!\d)(?:19|20)\d{2}[-/年](?:0[1-9]|1[0-2])[-/月](?:0[1-9]|[12][0-9]|3[01])日?(?!\d)",
                    "description": "日期",
                    "icon": "📅",
                },
                "md5": {
                    "pattern": r"(?<!\w)[a-fA-F0-9]{32}(?!\w)",
                    "description": "MD5哈希",
                    "icon": "🔒",
                },
                "base64": {
                    "pattern": r"(?<!\w)[A-Za-z0-9+/]{4,}={1,2}(?!\w)",
                    "description": "Base64编码",
                    "icon": "📄",
                },
            }
        }

        config_paths = [
            "config.json",
            os.path.join(os.path.dirname(__file__), "config.json"),
            self.get_resource_path("config.json"),
        ]

        for config_path in config_paths:
            try:
                if os.path.exists(config_path):
                    with open(config_path, "r", encoding="utf-8") as f:
                        user_config = json.load(f)
                        default_config.update(user_config)
                    break
            except Exception:
                continue
        return default_config

    # -------------------- UI --------------------
    def build_layout(self):
        container = ttk.Frame(self.root, padding=10)
        container.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(container)
        header.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(header, text="🔐 DataExtractorGUI Pro", style="Header.TLabel").pack(side=tk.LEFT)
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(header, textvariable=self.status_var, foreground="#2e7d32").pack(side=tk.RIGHT)

        self.notebook = ttk.Notebook(container)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_scan = ttk.Frame(self.notebook)
        self.tab_api = ttk.Frame(self.notebook)
        self.tab_rsa = ttk.Frame(self.notebook)
        self.tab_hash = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_scan, text="文本敏感信息提取")
        self.notebook.add(self.tab_api, text="接口未授权辅助")
        self.notebook.add(self.tab_rsa, text="RSA弱密钥分析")
        self.notebook.add(self.tab_hash, text="Hash/编码工具")

        self.build_scan_tab()
        self.build_api_tab()
        self.build_rsa_tab()
        self.build_hash_tab()

    # -------------------- tab1: 文本提取 --------------------
    def build_scan_tab(self):
        root = self.tab_scan
        root.columnconfigure(0, weight=1)
        root.rowconfigure(6, weight=1)

        path_frame = ttk.LabelFrame(root, text="1) 扫描目标")
        path_frame.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 6))
        path_frame.columnconfigure(1, weight=1)

        ttk.Label(path_frame, text="路径:").grid(row=0, column=0, padx=6, pady=8, sticky="w")
        self.target_var = tk.StringVar()
        ttk.Entry(path_frame, textvariable=self.target_var).grid(row=0, column=1, padx=6, pady=8, sticky="ew")
        ttk.Button(path_frame, text="文件", command=self.browse_file).grid(row=0, column=2, padx=4)
        ttk.Button(path_frame, text="目录", command=self.browse_directory).grid(row=0, column=3, padx=4)
        self.recursive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(path_frame, text="递归扫描", variable=self.recursive_var).grid(row=1, column=1, sticky="w", padx=6, pady=(0, 8))

        type_frame = ttk.LabelFrame(root, text="2) 数据类型")
        type_frame.grid(row=1, column=0, sticky="ew", padx=8, pady=6)
        for i in range(4):
            type_frame.columnconfigure(i, weight=1)

        self.type_vars = {}
        for idx, (data_type, cfg) in enumerate(self.patterns.items()):
            self.type_vars[data_type] = tk.BooleanVar(value=True)
            ttk.Checkbutton(type_frame, text=f"{cfg['icon']} {cfg['description']}", variable=self.type_vars[data_type]).grid(
                row=idx // 4, column=idx % 4, sticky="w", padx=10, pady=4
            )

        select_frame = ttk.Frame(type_frame)
        select_frame.grid(row=(len(self.patterns) // 4) + 1, column=0, columnspan=4, sticky="w", padx=10, pady=(4, 8))
        ttk.Button(select_frame, text="全选", command=self.select_all_types).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(select_frame, text="全不选", command=self.deselect_all_types).pack(side=tk.LEFT)

        out_frame = ttk.LabelFrame(root, text="3) 输出")
        out_frame.grid(row=2, column=0, sticky="ew", padx=8, pady=6)
        out_frame.columnconfigure(1, weight=1)

        self.output_var = tk.StringVar(value="output")
        ttk.Label(out_frame, text="目录:").grid(row=0, column=0, padx=6, pady=8, sticky="w")
        ttk.Entry(out_frame, textvariable=self.output_var).grid(row=0, column=1, padx=6, pady=8, sticky="ew")
        ttk.Button(out_frame, text="浏览", command=self.browse_output).grid(row=0, column=2, padx=6, pady=8)

        action_frame = ttk.Frame(root)
        action_frame.grid(row=3, column=0, sticky="ew", padx=8, pady=6)
        self.scan_button = ttk.Button(action_frame, text="开始扫描", command=self.start_scan)
        self.scan_button.pack(side=tk.LEFT, padx=(0, 6))
        self.export_button = ttk.Button(action_frame, text="导出结果(JSON)", command=self.export_results, state=tk.DISABLED)
        self.export_button.pack(side=tk.LEFT, padx=6)
        ttk.Button(action_frame, text="打开输出目录", command=self.open_output_dir).pack(side=tk.LEFT, padx=6)
        ttk.Button(action_frame, text="清空日志", command=self.clear_log).pack(side=tk.LEFT, padx=6)

        self.progress = ttk.Progressbar(root, mode="determinate")
        self.progress.grid(row=4, column=0, sticky="ew", padx=8, pady=(0, 6))
        self.progress_text = tk.StringVar(value="等待任务")
        ttk.Label(root, textvariable=self.progress_text).grid(row=5, column=0, sticky="w", padx=10)

        log_frame = ttk.LabelFrame(root, text="扫描日志")
        log_frame.grid(row=6, column=0, sticky="nsew", padx=8, pady=(6, 8))
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self.log_text = scrolledtext.ScrolledText(log_frame, font=("Consolas", 10), height=12)
        self.log_text.grid(row=0, column=0, sticky="nsew")

    # -------------------- tab2: API审计 --------------------
    def build_api_tab(self):
        root = self.tab_api
        root.columnconfigure(0, weight=1)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(1, weight=1)

        top = ttk.LabelFrame(root, text="接口审计输入")
        top.grid(row=0, column=0, columnspan=2, sticky="ew", padx=8, pady=8)

        hint = "粘贴 HTTP 报文或接口列表（自动提取 /api/...，去重、按长度排序、支持-拼接输出）"
        ttk.Label(top, text=hint).pack(anchor="w", padx=8, pady=(6, 2))

        self.api_input = scrolledtext.ScrolledText(top, height=8, font=("Consolas", 10))
        self.api_input.pack(fill=tk.BOTH, expand=True, padx=8, pady=6)

        btns = ttk.Frame(top)
        btns.pack(fill=tk.X, padx=8, pady=(0, 8))
        ttk.Button(btns, text="提取并排序", command=self.extract_api_paths).pack(side=tk.LEFT)
        ttk.Button(btns, text="清空", command=lambda: self.api_input.delete("1.0", tk.END)).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="复制拼接结果", command=self.copy_api_result).pack(side=tk.LEFT)

        left = ttk.LabelFrame(root, text="排序后接口")
        left.grid(row=1, column=0, sticky="nsew", padx=(8, 4), pady=(0, 8))
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        self.api_list = scrolledtext.ScrolledText(left, font=("Consolas", 10))
        self.api_list.grid(row=0, column=0, sticky="nsew")

        right = ttk.LabelFrame(root, text="提交串（-连接）")
        right.grid(row=1, column=1, sticky="nsew", padx=(4, 8), pady=(0, 8))
        right.rowconfigure(0, weight=1)
        right.columnconfigure(0, weight=1)
        self.api_output = scrolledtext.ScrolledText(right, font=("Consolas", 10))
        self.api_output.grid(row=0, column=0, sticky="nsew")

    # -------------------- tab3: RSA --------------------
    def build_rsa_tab(self):
        root = self.tab_rsa
        root.columnconfigure(0, weight=1)
        root.rowconfigure(2, weight=1)

        cfg = ttk.LabelFrame(root, text="输入 RSA 参数")
        cfg.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        cfg.columnconfigure(1, weight=1)

        ttk.Label(cfg, text="n (十进制或0x十六进制):").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.rsa_n_var = tk.StringVar()
        ttk.Entry(cfg, textvariable=self.rsa_n_var).grid(row=0, column=1, sticky="ew", padx=6, pady=6)

        ttk.Label(cfg, text="e:").grid(row=1, column=0, sticky="w", padx=6, pady=6)
        self.rsa_e_var = tk.StringVar(value="65537")
        ttk.Entry(cfg, textvariable=self.rsa_e_var).grid(row=1, column=1, sticky="ew", padx=6, pady=6)

        btns = ttk.Frame(cfg)
        btns.grid(row=2, column=1, sticky="w", padx=6, pady=(0, 8))
        ttk.Button(btns, text="Fermat分解并计算 d / md5(d)", command=self.run_rsa_fermat).pack(side=tk.LEFT)
        ttk.Button(btns, text="示例填充", command=self.fill_rsa_example).pack(side=tk.LEFT, padx=6)

        result = ttk.LabelFrame(root, text="分析结果")
        result.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 8))
        self.rsa_result = tk.StringVar(value="等待计算")
        ttk.Label(result, textvariable=self.rsa_result).pack(anchor="w", padx=8, pady=8)

        logf = ttk.LabelFrame(root, text="详情")
        logf.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 8))
        logf.rowconfigure(0, weight=1)
        logf.columnconfigure(0, weight=1)
        self.rsa_text = scrolledtext.ScrolledText(logf, font=("Consolas", 10))
        self.rsa_text.grid(row=0, column=0, sticky="nsew")

    # -------------------- tab4: hash / 编码 --------------------
    def build_hash_tab(self):
        root = self.tab_hash
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)

        top = ttk.LabelFrame(root, text="输入")
        top.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        top.columnconfigure(1, weight=1)

        ttk.Label(top, text="文本:").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.hash_input_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.hash_input_var).grid(row=0, column=1, sticky="ew", padx=6, pady=6)

        btns = ttk.Frame(top)
        btns.grid(row=1, column=1, sticky="w", padx=6, pady=(0, 8))
        ttk.Button(btns, text="计算 MD5/SHA1/SHA256", command=self.compute_hashes).pack(side=tk.LEFT)
        ttk.Button(btns, text="Base64编码", command=self.do_b64_encode).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="Base64解码", command=self.do_b64_decode).pack(side=tk.LEFT)

        out = ttk.LabelFrame(root, text="输出")
        out.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        out.rowconfigure(0, weight=1)
        out.columnconfigure(0, weight=1)
        self.hash_output = scrolledtext.ScrolledText(out, font=("Consolas", 10))
        self.hash_output.grid(row=0, column=0, sticky="nsew")

    # -------------------- 提取逻辑 --------------------
    def browse_file(self):
        filename = filedialog.askopenfilename(title="选择文件", filetypes=[("所有文件", "*.*")])
        if filename:
            self.target_var.set(filename)
            self.status_var.set(f"已选择文件: {os.path.basename(filename)}")

    def browse_directory(self):
        directory = filedialog.askdirectory(title="选择目录")
        if directory:
            self.target_var.set(directory)
            self.status_var.set(f"已选择目录: {os.path.basename(directory)}")

    def browse_output(self):
        directory = filedialog.askdirectory(title="选择输出目录")
        if directory:
            self.output_var.set(directory)

    def select_all_types(self):
        for var in self.type_vars.values():
            var.set(True)

    def deselect_all_types(self):
        for var in self.type_vars.values():
            var.set(False)

    def get_selected_types(self):
        return [t for t, var in self.type_vars.items() if var.get()]

    def log(self, msg: str):
        self.log_text.insert(tk.END, msg + "\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    def clear_log(self):
        self.log_text.delete("1.0", tk.END)

    def update_progress(self, value, text=""):
        self.progress["value"] = value
        if text:
            self.progress_text.set(text)
        self.root.update_idletasks()

    def start_scan(self):
        if self.is_scanning:
            return

        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("错误", "请选择扫描目标")
            return
        if not os.path.exists(target):
            messagebox.showerror("错误", "路径不存在")
            return

        selected = self.get_selected_types()
        if not selected:
            messagebox.showerror("错误", "请至少选择一种数据类型")
            return

        out_dir = self.output_var.get().strip() or "output"

        self.is_scanning = True
        self.scan_button.config(state=tk.DISABLED)
        self.export_button.config(state=tk.DISABLED)
        self.progress["value"] = 0
        self.progress_text.set("任务开始")

        th = threading.Thread(target=self.perform_scan, args=(target, selected, out_dir), daemon=True)
        th.start()

    def perform_scan(self, target, selected_types, output_dir):
        try:
            self.log("=" * 70)
            self.log("开始扫描")
            self.log(f"目标: {target}")
            self.log(f"类型: {', '.join(self.patterns[t]['description'] for t in selected_types)}")
            self.log(f"输出: {output_dir}")
            output_path = Path(output_dir)
            output_path.mkdir(exist_ok=True)

            if os.path.isfile(target):
                self.update_progress(30, "扫描单文件")
                result = self.scan_file(target, selected_types)
                self.scan_results = {target: result} if result else {}
                if result:
                    self.update_progress(70, "写出结果")
                    self.save_results(result, output_path)
            else:
                self.update_progress(10, "扫描目录")
                all_results = self.scan_directory(target, selected_types)
                self.scan_results = all_results
                if all_results:
                    self.update_progress(80, "汇总写出")
                    self.save_batch_results(all_results, output_path)

            self.update_progress(100, "完成")
            self.log("扫描完成")
        except Exception as exc:
            self.log(f"扫描异常: {exc}")
        finally:
            self.is_scanning = False
            self.root.after(0, self.on_scan_done)

    def on_scan_done(self):
        self.scan_button.config(state=tk.NORMAL)
        if self.scan_results:
            self.export_button.config(state=tk.NORMAL)
        self.status_var.set("扫描已结束")

    def scan_file(self, file_path, selected_types):
        self.log(f"处理: {file_path}")
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as exc:
            self.log(f"读取失败: {exc}")
            return None

        results = {}
        for data_type in selected_types:
            pattern = self.patterns[data_type]["pattern"]
            matches = re.findall(pattern, content)
            uniq = []
            for m in matches:
                if m not in uniq:
                    uniq.append(m)
            if uniq:
                results[data_type] = uniq
                self.log(f"  {self.patterns[data_type]['description']}: {len(uniq)}")
        return results or None

    def scan_directory(self, directory, selected_types):
        exts = {".txt", ".log", ".conf", ".js", ".css", ".html", ".xml", ".json", ".yaml", ".yml", ".csv", ".md", ".ini", ".config"}
        root = Path(directory)
        iterator = root.rglob("*") if self.recursive_var.get() else root.glob("*")
        files = [f for f in iterator if f.is_file() and f.suffix.lower() in exts]
        total = len(files)

        all_results = {}
        if total == 0:
            return all_results

        for idx, fp in enumerate(files, start=1):
            p = 10 + (idx / total) * 60
            self.update_progress(p, f"扫描中 {idx}/{total}")
            res = self.scan_file(str(fp), selected_types)
            if res:
                all_results[str(fp)] = res
        return all_results

    def save_results(self, results, output_path: Path):
        total = 0
        for dt, matches in results.items():
            with open(output_path / f"{dt}.txt", "w", encoding="utf-8") as f:
                f.write(json.dumps(matches, ensure_ascii=False))
            total += len(matches)
        self.log(f"输出完成，共 {total} 条")

    def save_batch_results(self, all_results, output_path: Path):
        merged = {}
        for file_result in all_results.values():
            for dt, vals in file_result.items():
                merged.setdefault(dt, []).extend(vals)

        for dt in list(merged.keys()):
            uniq = []
            for v in merged[dt]:
                if v not in uniq:
                    uniq.append(v)
            merged[dt] = uniq

        self.save_results(merged, output_path)
        self.log(f"命中文件数: {len(all_results)}")

    def export_results(self):
        if not self.scan_results:
            messagebox.showwarning("提示", "暂无结果")
            return

        filename = filedialog.asksaveasfilename(
            title="导出 JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All", "*.*")],
        )
        if not filename:
            return

        payload = {
            "export_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "selected_types": self.get_selected_types(),
            "scan_results": self.scan_results,
        }
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        self.log(f"导出成功: {filename}")

    def open_output_dir(self):
        path = self.output_var.get().strip() or "output"
        if not os.path.exists(path):
            messagebox.showwarning("提示", "目录不存在")
            return

        try:
            if sys.platform.startswith("win"):
                os.startfile(path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as exc:
            messagebox.showerror("错误", f"打开失败: {exc}")

    # -------------------- API工具 --------------------
    def extract_api_paths(self):
        text = self.api_input.get("1.0", tk.END)
        found = re.findall(r"/api(?:/[A-Za-z0-9_\-.]+)+", text)
        unique = sorted(set(found), key=lambda x: (len(x), x))

        self.api_list.delete("1.0", tk.END)
        self.api_output.delete("1.0", tk.END)

        if not unique:
            self.api_list.insert(tk.END, "未发现 /api/... 接口")
            return

        self.api_list.insert(tk.END, "\n".join(unique))
        self.api_output.insert(tk.END, "-".join(unique))
        self.status_var.set(f"API提取完成: {len(unique)} 个")

    def copy_api_result(self):
        data = self.api_output.get("1.0", tk.END).strip()
        if not data:
            messagebox.showwarning("提示", "没有可复制内容")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(data)
        self.status_var.set("提交串已复制")

    # -------------------- RSA工具 --------------------
    def fill_rsa_example(self):
        self.rsa_n_var.set("0x00c2d05475fb878b30fa3d336413eb6714774e9a1889c826ca4b9d88d86b833f98d8748c54e3ca15ef605715b4ad9abbc6d796dc1d6f112c8e59e77228876f0de42a91272ec5d7655ab9db54f6395ab497690dfe3a328f0685421723c36793e6329fab0ba202582589998122efaae4bc3edb53937e20ea0a4849c0374c49170b0930c4670bea6764202dc53d9df5e756cffd05ab502bb079b097c8b42cdf513b159b3f3dea776561fbec8c54c3f6e271b020166284323f39ff57fcd7bb637519be7813be419172a01b4d4ddb3880c2e1da3567f07687c5f84bb1262d2fba757f95e933a0ab7c6ff7facedace2daa025fc02e6f7a31fb549873a43ddb42aba77ee3")
        self.rsa_e_var.set("65537")

    def run_rsa_fermat(self):
        n_raw = self.rsa_n_var.get().strip().lower()
        e_raw = self.rsa_e_var.get().strip()
        if not n_raw or not e_raw:
            messagebox.showerror("错误", "请填写 n 和 e")
            return

        try:
            n = int(n_raw, 16) if n_raw.startswith("0x") else int(n_raw)
            e = int(e_raw)
        except ValueError:
            messagebox.showerror("错误", "n/e 格式错误")
            return

        try:
            p, q = self.fermat_factor(n)
            phi = (p - 1) * (q - 1)
            d = pow(e, -1, phi)
            md5_d = hashlib.md5(str(d).encode()).hexdigest()

            self.rsa_result.set(f"成功：q-p={q-p} | md5(d)={md5_d}")
            self.rsa_text.delete("1.0", tk.END)
            self.rsa_text.insert(
                tk.END,
                f"p = {p}\n\nq = {q}\n\nphi(n) = {phi}\n\nd = {d}\n\nmd5(d) = {md5_d}\n",
            )
            self.status_var.set("RSA分析完成")
        except Exception as exc:
            messagebox.showerror("错误", f"计算失败: {exc}")

    @staticmethod
    def fermat_factor(n: int, max_iterations: int = 1_000_000, max_seconds: float = 3.0):
        from math import isqrt

        if n <= 1:
            raise ValueError("n 必须大于 1")
        if n % 4 == 2:
            raise ValueError("n % 4 == 2 时不存在整数平方差分解")
        if n % 2 == 0:
            raise ValueError("Fermat 分解仅支持奇数 n")
        if max_iterations <= 0:
            raise ValueError("max_iterations 必须大于 0")
        if max_seconds <= 0:
            raise ValueError("max_seconds 必须大于 0")

        a = isqrt(n)
        if a * a < n:
            a += 1
        start = time.monotonic()
        for _ in range(max_iterations):
            if time.monotonic() - start > max_seconds:
                raise TimeoutError("Fermat 分解超时，请确认 n 是否适合该方法")
            b2 = a * a - n
            b = isqrt(b2)
            if b * b == b2:
                p = a - b
                q = a + b
                if p <= 1 or q <= 1:
                    raise ValueError("未找到有效因子")
                return p, q
            a += 1
        raise ValueError("超过最大迭代次数，未找到可行分解")

    # -------------------- Hash工具 --------------------
    def compute_hashes(self):
        text = self.hash_input_var.get()
        if text == "":
            messagebox.showwarning("提示", "请输入文本")
            return
        data = text.encode("utf-8")
        out = [
            f"MD5    : {hashlib.md5(data).hexdigest()}",
            f"SHA1   : {hashlib.sha1(data).hexdigest()}",
            f"SHA256 : {hashlib.sha256(data).hexdigest()}",
        ]
        self.hash_output.insert(tk.END, "\n".join(out) + "\n\n")

    def do_b64_encode(self):
        text = self.hash_input_var.get().encode("utf-8")
        self.hash_output.insert(tk.END, "Base64编码: " + base64.b64encode(text).decode() + "\n\n")

    def do_b64_decode(self):
        raw = self.hash_input_var.get().strip()
        try:
            data = base64.b64decode(raw, validate=True).decode("utf-8", errors="replace")
            self.hash_output.insert(tk.END, "Base64解码: " + data + "\n\n")
        except Exception as exc:
            messagebox.showerror("错误", f"Base64 解码失败: {exc}")


def main():
    root = tk.Tk()
    app = DataExtractorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()

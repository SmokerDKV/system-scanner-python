#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
系统检测工具 - 图形界面版本
支持用户输入目标IP，可视化显示检测结果
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
from detector import SystemDetector


class SystemDetectorGUI:
    """系统检测工具图形界面"""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("系统检测工具 v1.0")
        self.root.geometry("750x650")
        self.root.resizable(True, True)
        
        # 设置窗口背景色
        self.root.configure(bg='#f0f0f0')
        
        # 创建检测器实例
        self.detector = None
        self.is_detecting = False
        
        # 设置界面
        self.setup_ui()
        
    def setup_ui(self):
        """设置用户界面"""
        # 主框架
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # 配置网格权重
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        # ========== 标题 ==========
        title_label = tk.Label(
            main_frame, 
            text="系统检测工具", 
            font=("微软雅黑", 16, "bold"),
            fg="#2c3e50",
            bg='#f0f0f0'
        )
        title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))
        
        # ========== 输入区域 ==========
        # 目标IP输入
        ip_label = tk.Label(
            main_frame, 
            text="目标IP地址:", 
            font=("微软雅黑", 10, "bold"),
            bg='#f0f0f0'
        )
        ip_label.grid(row=1, column=0, sticky=tk.W, pady=(0, 10))
        
        self.target_ip = tk.StringVar(value="192.168.221.143")
        self.ip_entry = ttk.Entry(main_frame, textvariable=self.target_ip, width=30, font=("微软雅黑", 10))
        self.ip_entry.grid(row=1, column=1, sticky=(tk.W, tk.E), pady=(0, 10), padx=(10, 0))
        
        # 端口输入
        port_label = tk.Label(
            main_frame, 
            text="SSH端口:", 
            font=("微软雅黑", 10, "bold"),
            bg='#f0f0f0'
        )
        port_label.grid(row=2, column=0, sticky=tk.W, pady=(0, 10))
        
        self.target_port = tk.IntVar(value=22)
        self.port_entry = ttk.Entry(main_frame, textvariable=self.target_port, width=10, font=("微软雅黑", 10))
        self.port_entry.grid(row=2, column=1, sticky=(tk.W, tk.E), pady=(0, 10), padx=(10, 0))
        
        # 详细模式选项
        self.verbose_mode = tk.BooleanVar(value=False)
        self.verbose_check = ttk.Checkbutton(
            main_frame, 
            text="详细模式（显示检测过程）", 
            variable=self.verbose_mode
        )
        self.verbose_check.grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(0, 15))
        
        # ========== 检测按钮 ==========
        self.detect_button = tk.Button(
            main_frame,
            text="开始检测",
            command=self.start_detection,
            font=("微软雅黑", 11, "bold"),
            bg="#3498db",
            fg="white",
            activebackground="#2980b9",
            activeforeground="white",
            cursor="hand2",
            width=15,
            height=1
        )
        self.detect_button.grid(row=4, column=0, columnspan=2, pady=(0, 20))
        
        # ========== 进度条 ==========
        self.progress = ttk.Progressbar(
            main_frame,
            mode='indeterminate',
            length=400
        )
        self.progress.grid(row=5, column=0, columnspan=2, pady=(0, 15), sticky=(tk.W, tk.E))
        
        # ========== 结果显示区域 ==========
        # 结果框架
        result_frame = ttk.LabelFrame(main_frame, text="检测结果", padding="10")
        result_frame.grid(row=6, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        result_frame.columnconfigure(0, weight=1)
        
        # 结果文本区域
        self.result_text = scrolledtext.ScrolledText(
            result_frame,
            width=70,
            height=18,
            font=("Consolas", 9),
            wrap=tk.WORD
        )
        self.result_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # 配置结果框架的网格权重
        main_frame.rowconfigure(6, weight=1)
        result_frame.rowconfigure(0, weight=1)
        
        # ========== 底部按钮 ==========
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=7, column=0, columnspan=2, pady=(0, 5))
        
        clear_button = tk.Button(
            button_frame,
            text="清空结果",
            command=self.clear_result,
            font=("微软雅黑", 9),
            bg="#95a5a6",
            fg="white",
            activebackground="#7f8c8d",
            cursor="hand2",
            width=10
        )
        clear_button.pack(side=tk.LEFT, padx=5)
        
        about_button = tk.Button(
            button_frame,
            text="关于",
            command=self.show_about,
            font=("微软雅黑", 9),
            bg="#95a5a6",
            fg="white",
            activebackground="#7f8c8d",
            cursor="hand2",
            width=10
        )
        about_button.pack(side=tk.LEFT, padx=5)
        
        # 状态栏
        self.status_label = tk.Label(
            main_frame,
            text="就绪",
            font=("微软雅黑", 9),
            fg="#7f8c8d",
            bg='#f0f0f0',
            anchor=tk.W
        )
        self.status_label.grid(row=8, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
    def start_detection(self):
        """开始检测（在单独线程中运行）"""
        if self.is_detecting:
            messagebox.showwarning("警告", "检测正在进行中，请稍候...")
            return
        
        # 获取输入
        target = self.target_ip.get().strip()
        port = self.target_port.get()
        
        if not target:
            messagebox.showerror("错误", "请输入目标IP地址")
            return
        
        # 清空之前的结果
        self.clear_result()
        
        # 更新UI状态
        self.is_detecting = True
        self.detect_button.config(state=tk.DISABLED, text="检测中...")
        self.progress.start(10)
        self.status_label.config(text=f"正在检测 {target}...", fg="#3498db")
        
        # 在单独线程中执行检测
        detection_thread = threading.Thread(
            target=self.perform_detection,
            args=(target, port),
            daemon=True
        )
        detection_thread.start()
    
    def perform_detection(self, target, port):
        """执行检测（在后台线程中运行）"""
        try:
            # 创建检测器
            self.detector = SystemDetector(verbose=self.verbose_mode.get())
            
            # 执行检测
            result = self.detector.detect(target=target, port=port)
            
            # 更新UI（在主线程中）
            self.root.after(0, self.display_result, result)
            
        except Exception as e:
            self.root.after(0, self.show_error, str(e))
    
    def display_result(self, result):
        """显示检测结果"""
        self.result_text.delete(1.0, tk.END)
        
        # 检测结果标题
        self.result_text.insert(tk.END, "="*60 + "\n")
        self.result_text.insert(tk.END, "系统检测结果\n", "title")
        self.result_text.insert(tk.END, "="*60 + "\n\n")
        
        # 基本信息
        self.result_text.insert(tk.END, "【基本信息】\n", "header")
        self.result_text.insert(tk.END, f"  目标地址: {result['target']}\n")
        self.result_text.insert(tk.END, f"  在线状态: {'在线' if result['details'].get('online', False) else '离线'}\n\n")
        
        # 检测结果
        self.result_text.insert(tk.END, "【检测结果】\n", "header")
        
        # 根据信任指数设置颜色标记
        confidence = result['confidence']
        if confidence >= 80:
            confidence_mark = "✅ 高度可信"
        elif confidence >= 60:
            confidence_mark = "⚠️ 中等可信"
        elif confidence >= 30:
            confidence_mark = "❓ 较低可信"
        else:
            confidence_mark = "❌ 不可信"
        
        self.result_text.insert(tk.END, f"  操作系统: {result['os_type']}\n")
        self.result_text.insert(tk.END, f"  系统版本: {result['os_version']}\n")
        self.result_text.insert(tk.END, f"  信任指数: {confidence}% ({confidence_mark})\n")
        self.result_text.insert(tk.END, f"  检测方法: {result['detection_method']}\n\n")
        
        # 详细信息
        if result.get('details'):
            self.result_text.insert(tk.END, "【详细信息】\n", "header")
            
            if 'open_ports' in result['details'] and result['details']['open_ports']:
                ports_str = ", ".join(result['details']['open_ports'])
                self.result_text.insert(tk.END, f"  开放端口: {ports_str}\n")
            
            if 'all_detections' in result['details']:
                self.result_text.insert(tk.END, "  各方法检测结果:\n")
                for detection in result['details']['all_detections']:
                    self.result_text.insert(tk.END, f"    • {detection}\n")
            
            if 'consistency' in result['details']:
                self.result_text.insert(tk.END, f"  一致性: {result['details']['consistency']}\n")
            
            if 'warning' in result['details']:
                self.result_text.insert(tk.END, f"  警告: {result['details']['warning']}\n")
        
        # 配置文本样式
        self.result_text.tag_config("title", font=("微软雅黑", 12, "bold"), foreground="#2c3e50")
        self.result_text.tag_config("header", font=("微软雅黑", 10, "bold"), foreground="#2980b9")
        
        # 完成检测
        self.detection_complete()
        self.status_label.config(text=f"检测完成 - {result['target']}", fg="#27ae60")
    
    def show_error(self, error_msg):
        """显示错误信息"""
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, "="*60 + "\n")
        self.result_text.insert(tk.END, "检测失败\n", "title")
        self.result_text.insert(tk.END, "="*60 + "\n\n")
        self.result_text.insert(tk.END, f"错误信息: {error_msg}\n")
        self.result_text.insert(tk.END, "\n可能原因:\n")
        self.result_text.insert(tk.END, "  1. 目标主机不可达\n")
        self.result_text.insert(tk.END, "  2. 网络连接问题\n")
        self.result_text.insert(tk.END, "  3. 防火墙阻止了连接\n")
        self.result_text.tag_config("title", font=("微软雅黑", 12, "bold"), foreground="#e74c3c")
        
        self.detection_complete()
        self.status_label.config(text=f"检测失败: {error_msg}", fg="#e74c3c")
    
    def detection_complete(self):
        """检测完成后的清理工作"""
        self.is_detecting = False
        self.detect_button.config(state=tk.NORMAL, text="开始检测")
        self.progress.stop()
    
    def clear_result(self):
        """清空结果显示"""
        self.result_text.delete(1.0, tk.END)
    
    def show_about(self):
        """显示关于对话框"""
        about_text = """系统检测工具 v1.0

功能：
• 检测目标系统操作系统类型
• 识别系统版本信息
• 自动计算信任指数
• 支持SSH Banner、HTTP Banner、TTL分析

检测方法：
• SSH Banner分析
• HTTP Banner分析
• TTL值分析
• 端口开放情况分析

作者：Smoker
"""
        messagebox.showinfo("关于", about_text)
    
    def run(self):
        """运行GUI应用"""
        self.root.mainloop()


def main():
    """主函数"""
    app = SystemDetectorGUI()
    app.run()


if __name__ == '__main__':
    main()
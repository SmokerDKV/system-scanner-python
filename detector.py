#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
系统检测核心模块 - 基于证据权重累加系统
重点：SSH → HTTPS → IIS → 证据冲突分析
"""

import socket
import re
import subprocess
import ssl
from typing import Dict, Tuple, Optional, List
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class Evidence:
    """证据收集器"""
    votes: Dict[str, int] = field(default_factory=dict)  # os_type -> total weight
    versions: List[str] = field(default_factory=list)    # 版本信息列表
    details: List[str] = field(default_factory=list)     # 详细信息列表
    conflicts: List[str] = field(default_factory=list)   # 冲突记录
    
    def vote(self, os_type: str, weight: int, detail: str = ""):
        """为某个操作系统类型投票"""
        self.votes[os_type] = self.votes.get(os_type, 0) + weight
        if detail:
            self.details.append(detail)
    
    def add_version(self, version_info: str):
        """添加版本信息"""
        if version_info not in self.versions:
            self.versions.append(version_info)
    
    def add_detail(self, detail: str):
        """添加详细信息"""
        self.details.append(detail)
    
    def add_conflict(self, conflict: str):
        """添加冲突记录"""
        self.conflicts.append(conflict)
    
    def get_best_os(self) -> Tuple[str, int]:
        """获取得分最高的操作系统"""
        if not self.votes:
            return ("Unknown", 0)
        best = max(self.votes.items(), key=lambda x: x[1])
        return best
    
    def get_all_votes(self) -> Dict[str, int]:
        """获取所有投票结果"""
        return dict(sorted(self.votes.items(), key=lambda x: x[1], reverse=True))
    
    def get_total_weight(self) -> int:
        """获取总权重"""
        return sum(self.votes.values())
    
    def calculate_confidence(self, best_weight: int, total_weight: int) -> int:
        """计算置信度百分比 = best_weight / total_weight"""
        if total_weight == 0:
            return 0
        return int((best_weight / total_weight) * 100)
    
    def get_fingerprint_level(self) -> str:
        """获取指纹等级"""
        # 检查是否有强证据
        for detail in self.details:
            if "SSH" in detail and ("Ubuntu" in detail or "Debian" in detail or "CentOS" in detail):
                return "strong"
            if "HTTPS" in detail and "IIS" in detail:
                return "strong"
            if "HTTP" in detail and "IIS" in detail:
                return "medium"
        return "weak"


class SystemDetector:
    """系统检测器 - 基于证据权重累加"""
    
    TIMEOUT = 3
    
    # Linux发行版特征库
    LINUX_DISTROS = {
        'ubuntu': 'Ubuntu',
        'debian': 'Debian', 
        'centos': 'CentOS',
        'rocky': 'Rocky Linux',
        'almalinux': 'AlmaLinux',
        'alma': 'AlmaLinux',
        'rhel': 'RHEL',
        'fedora': 'Fedora',
        'arch': 'Arch Linux',
        'gentoo': 'Gentoo',
        'opensuse': 'openSUSE',
        'suse': 'SUSE Linux',
        'oracle': 'Oracle Linux',
        'amzn': 'Amazon Linux',
        'amazon': 'Amazon Linux',
    }
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
    
    def _log(self, message: str):
        if self.verbose:
            print(f"[INFO] {message}")
    
    def _check_port(self, host: str, port: int) -> bool:
        """检查端口是否开放"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.TIMEOUT)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def _get_banner(self, host: str, port: int, timeout: int = 3) -> Optional[str]:
        """获取端口banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            banner = sock.recv(1024).decode('utf-8', errors='replace').strip()
            sock.close()
            return banner
        except:
            return None
    
    def _get_https_banner(self, host: str, port: int = 443) -> Optional[str]:
        """获取HTTPS banner (支持SNI)"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.TIMEOUT)
            sock.connect((host, port))
            
            ssl_sock = context.wrap_socket(sock, server_hostname=host)
            
            # 发送HTTP请求获取Server头
            request = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            ssl_sock.send(request)
            
            response = b""
            while True:
                try:
                    chunk = ssl_sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                except:
                    break
            
            ssl_sock.close()
            return response.decode('utf-8', errors='replace')
        except:
            return None
    
    def _ping_host(self, host: str) -> bool:
        """检测主机是否在线"""
        try:
            param = '-n' if subprocess.os.name == 'nt' else '-c'
            command = ['ping', param, '1', host]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            return result.returncode == 0
        except:
            return False
    
    def _get_ttl(self, host: str) -> Optional[int]:
        """获取TTL值（辅助证据，权重极低）"""
        try:
            param = '-n' if subprocess.os.name == 'nt' else '-c'
            command = ['ping', param, '1', host]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
            if result.returncode == 0:
                ttl_match = re.search(r'ttl[=:](\d+)', result.stdout, re.IGNORECASE)
                if ttl_match:
                    return int(ttl_match.group(1))
        except:
            pass
        return None
    
    # ==================== 证据收集函数 ====================
    
    def check_windows_ports(self, target: str, ev: Evidence):
        """
        检查Windows特征端口 - 只作为存在性证据，不用于版本判断
        权重：每个开放端口累加
        """
        windows_ports = {
            445: "SMB (Windows文件共享)",
            3389: "RDP (Windows远程桌面)",
            135: "RPC (Windows远程过程调用)",
            139: "NetBIOS (Windows网络共享)"
        }
        
        open_ports = []
        for port, desc in windows_ports.items():
            if self._check_port(target, port):
                open_ports.append(f"{port}({desc})")
                if port == 445:
                    ev.vote("Windows", 5, f"SMB端口445开放 - 强Windows特征")
                elif port == 3389:
                    ev.vote("Windows", 4, f"RDP端口3389开放 - Windows远程桌面")
                elif port == 135:
                    ev.vote("Windows", 2, f"RPC端口135开放 - Windows特征")
                elif port == 139:
                    ev.vote("Windows", 1, f"NetBIOS端口139开放 - Windows特征")
        
        if open_ports:
            ev.add_detail(f"开放Windows特征端口: {', '.join(open_ports)}")
        else:
            ev.add_detail("Windows特征端口 (135/139/445/3389): 全部关闭")
    
    def check_smb_presence(self, target: str, ev: Evidence):
        """
        SMB端口存在性检测 - 不尝试解析Banner（因为SMB不会返回可读文本）
        只作为Windows存在的强证据
        """
        if self._check_port(target, 445):
            ev.vote("Windows", 6, "SMB端口445开放 - Windows核心服务")
            ev.add_detail("SMB (445): 端口开放")
        else:
            ev.add_detail("SMB (445): 端口关闭")
    
    def check_rdp_presence(self, target: str, ev: Evidence):
        """
        RDP端口存在性检测 - 不尝试解析二进制Banner
        只作为Windows存在的辅助证据
        """
        if self._check_port(target, 3389):
            ev.vote("Windows", 4, "RDP端口3389开放 - Windows远程桌面服务")
            ev.add_detail("RDP (3389): 端口开放")
        else:
            ev.add_detail("RDP (3389): 端口关闭")
    
    def check_ssh(self, target: str, ev: Evidence):
        """
        SSH Banner深度解析 - Linux/Unix系统的核心证据
        
        真实格式示例:
        SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8
        SSH-2.0-OpenSSH_8.9p1 Debian-5
        SSH-2.0-OpenSSH_8.0
        """
        if not self._check_port(target, 22):
            ev.add_detail("SSH (22): 端口关闭")
            return
        
        banner = self._get_banner(target, 22)
        if not banner:
            ev.vote("Linux/Unix", 1, "SSH端口开放（无banner）")
            ev.add_detail("SSH (22): 端口开放，无banner")
            return
        
        ev.add_detail(f"SSH Banner: {banner}")
        banner_lower = banner.lower()
        
        # 解析 Ubuntu (如: Ubuntu-3ubuntu13.8)
        ubuntu_match = re.search(r'[Uu]buntu[-_](\d+ubuntu\d+(?:\.\d+)?)', banner)
        if ubuntu_match:
            ev.vote("Ubuntu", 10, f"SSH: Ubuntu {ubuntu_match.group(1)}")
            ev.add_version(f"Ubuntu {ubuntu_match.group(1)}")
            return
        
        # 解析 Debian (如: Debian-5, Debian-2+deb12u2)
        debian_match = re.search(r'[Dd]ebian[-_](\d+(?:\+\w+)?)', banner)
        if debian_match:
            ev.vote("Debian", 10, f"SSH: Debian {debian_match.group(1)}")
            ev.add_version(f"Debian {debian_match.group(1)}")
            return
        
        # 解析 CentOS
        centos_match = re.search(r'[Cc]ent[Oo][Ss][-_]?(\d+)', banner)
        if centos_match:
            ev.vote("CentOS", 10, f"SSH: CentOS {centos_match.group(1)}")
            ev.add_version(f"CentOS {centos_match.group(1)}")
            return
        
        # 解析 Rocky Linux
        rocky_match = re.search(r'[Rr]ocky[-_]?(\d+)', banner)
        if rocky_match:
            ev.vote("Rocky Linux", 10, f"SSH: Rocky Linux {rocky_match.group(1)}")
            ev.add_version(f"Rocky Linux {rocky_match.group(1)}")
            return
        
        # 解析 AlmaLinux
        alma_match = re.search(r'[Aa]lma[Ll]inux[-_]?(\d+)', banner)
        if alma_match:
            ev.vote("AlmaLinux", 10, f"SSH: AlmaLinux {alma_match.group(1)}")
            ev.add_version(f"AlmaLinux {alma_match.group(1)}")
            return
        
        # 解析 Fedora
        fedora_match = re.search(r'[Ff]edora[-_]?(\d+)', banner)
        if fedora_match:
            ev.vote("Fedora", 10, f"SSH: Fedora {fedora_match.group(1)}")
            ev.add_version(f"Fedora {fedora_match.group(1)}")
            return
        
        # 解析 Kali
        kali_match = re.search(r'[Kk]ali[-_]?(\d+\.\d+)', banner)
        if kali_match:
            ev.vote("Kali Linux", 10, f"SSH: Kali Linux {kali_match.group(1)}")
            ev.add_version(f"Kali Linux {kali_match.group(1)}")
            return
        
        # 解析 Oracle Linux
        oracle_match = re.search(r'[Oo]racle[-_]?(\d+)', banner)
        if oracle_match:
            ev.vote("Oracle Linux", 10, f"SSH: Oracle Linux {oracle_match.group(1)}")
            ev.add_version(f"Oracle Linux {oracle_match.group(1)}")
            return
        
        # 解析 Amazon Linux
        if 'amzn' in banner_lower or 'amazon' in banner_lower:
            ev.vote("Amazon Linux", 10, "SSH: Amazon Linux")
            ev.add_version("Amazon Linux")
            return
        
        # 解析 openSUSE
        suse_match = re.search(r'[Oo]pen[Ss]USE[-_]?(\d+\.\d+)', banner)
        if suse_match:
            ev.vote("openSUSE", 10, f"SSH: openSUSE {suse_match.group(1)}")
            ev.add_version(f"openSUSE {suse_match.group(1)}")
            return
        
        # 通用Linux检测
        if 'linux' in banner_lower:
            kernel_match = re.search(r'[Ll]inux[-_](\d+\.\d+\.\d+)', banner)
            if kernel_match:
                ev.vote("Linux", 6, f"SSH: Linux Kernel {kernel_match.group(1)}")
                ev.add_version(f"Linux Kernel {kernel_match.group(1)}")
            else:
                ev.vote("Linux", 5, "SSH: Linux系统")
            return
        
        # Windows OpenSSH (Windows Server 2019+)
        if 'windows' in banner_lower:
            ev.vote("Windows", 6, f"SSH: Windows ({banner[:50]})")
            return
        
        # 未知但SSH开放
        ev.vote("Linux/Unix", 2, f"SSH端口开放: {banner[:50]}")
    
    def check_http_server(self, target: str, ev: Evidence, port: int = 80, protocol: str = "HTTP"):
        """
        HTTP/HTTPS Server Header检测
        权重：根据Server头信息精确度
        """
        if not self._check_port(target, port):
            ev.add_detail(f"{protocol} ({port}): 端口关闭")
            return
        
        # 获取响应
        try:
            if protocol == "HTTPS":
                response = self._get_https_banner(target, port)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.TIMEOUT)
                sock.connect((target, port))
                request = f"GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode()
                sock.send(request)
                response = b""
                while True:
                    try:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                    except:
                        break
                sock.close()
                response = response.decode('utf-8', errors='replace')
            
            if not response:
                ev.add_detail(f"{protocol} ({port}): 无响应")
                ev.vote("Linux/Unix", 1, f"{protocol}端口开放")
                return
            
            # 提取Server头
            server_match = re.search(r'Server:\s*(.+?)(?:\r|\n)', response, re.IGNORECASE)
            if not server_match:
                ev.add_detail(f"{protocol} ({port}): 无Server头")
                ev.vote("Linux/Unix", 1, f"{protocol}服务开放")
                return
            
            server_header = server_match.group(1)
            ev.add_detail(f"{protocol} Server: {server_header}")
            server_lower = server_header.lower()
            
            # IIS检测 -> Windows
            if 'iis' in server_lower or 'microsoft-iis' in server_lower:
                version_match = re.search(r'iis/(\d+\.\d+)', server_lower)
                if version_match:
                    iis_version = version_match.group(1)
                    # IIS 10.0 可能对应 Windows Server 2016/2019/2022 或 Windows 10/11
                    ev.vote("Windows", 9, f"{protocol}: IIS {iis_version}")
                    ev.add_version(f"Windows (IIS {iis_version})")
                else:
                    ev.vote("Windows", 9, f"{protocol}: Microsoft IIS")
                    ev.add_version("Windows (IIS)")
                return
            
            # nginx + 发行版
            if 'nginx' in server_lower:
                for distro_key, distro_name in self.LINUX_DISTROS.items():
                    if distro_key in server_lower:
                        ev.vote(distro_name, 8, f"{protocol}: {server_header}")
                        ev.add_version(f"{distro_name} (nginx)")
                        return
                ev.vote("Linux", 5, f"{protocol}: {server_header}")
                return
            
            # Apache + 发行版
            if 'apache' in server_lower:
                for distro_key, distro_name in self.LINUX_DISTROS.items():
                    if distro_key in server_lower:
                        ev.vote(distro_name, 8, f"{protocol}: {server_header}")
                        ev.add_version(f"{distro_name} (Apache)")
                        return
                ev.vote("Linux", 5, f"{protocol}: {server_header}")
                return
            
            # 直接包含发行版名称
            for distro_key, distro_name in self.LINUX_DISTROS.items():
                if distro_key in server_lower:
                    ev.vote(distro_name, 7, f"{protocol}: {server_header}")
                    ev.add_version(distro_name)
                    return
            
            # 通用Linux
            ev.vote("Linux/Unix", 2, f"{protocol}服务开放: {server_header}")
                
        except Exception as e:
            ev.add_detail(f"{protocol}检测失败: {e}")
    
    def check_https_server(self, target: str, ev: Evidence):
        """HTTPS Server检测 - 扩展443, 8443, 9443端口"""
        https_ports = [443, 8443, 9443]
        
        for port in https_ports:
            if self._check_port(target, port):
                self.check_http_server(target, ev, port, "HTTPS")
                return  # 找到一个即可
        
        ev.add_detail("HTTPS (443/8443/9443): 全部关闭")
    
    def check_ttl(self, target: str, ev: Evidence):
        """
        TTL检测 - 辅助证据，权重极低（+1）
        因为TTL受路由跳数、NAT、VPN、云厂商影响
        """
        ttl = self._get_ttl(target)
        if ttl is None:
            ev.add_detail("TTL检测: 失败")
            return
        
        ev.add_detail(f"TTL值: {ttl}")
        
        # TTL权重极低，仅作辅助参考
        if 110 <= ttl <= 128:
            ev.vote("Windows", 1, f"TTL={ttl} -> 可能是Windows")
        elif 50 <= ttl <= 64:
            ev.vote("Linux/Unix", 1, f"TTL={ttl} -> 可能是Linux/Unix")
        elif 128 < ttl <= 255:
            ev.vote("Unix/Solaris", 1, f"TTL={ttl} -> 可能是Unix")
    
    def analyze_conflicts(self, ev: Evidence):
        """
        证据冲突分析
        检测是否可能出现 Docker / WSL / 反向代理 等场景
        """
        all_votes = ev.get_all_votes()
        if len(all_votes) < 2:
            return
        
        # 获取前两个高权重结果
        items = list(all_votes.items())
        if len(items) >= 2:
            first_os, first_weight = items[0]
            second_os, second_weight = items[1]
            
            # 如果两个结果权重接近（差距<30%），可能存在冲突
            if second_weight > 0 and (first_weight - second_weight) / first_weight < 0.3:
                conflict_desc = f"证据冲突: {first_os}({first_weight}) vs {second_os}({second_weight})"
                ev.add_conflict(conflict_desc)
                
                # 添加可能的原因
                if ("Ubuntu" in first_os or "Debian" in first_os) and "Windows" in second_os:
                    ev.add_conflict("可能原因: WSL (Windows Subsystem for Linux) 或 Docker Desktop")
                elif ("Linux" in first_os) and "Windows" in second_os:
                    ev.add_conflict("可能原因: 反向代理/负载均衡 或 虚拟化环境")
    
    # ==================== 综合检测 ====================
    
    def detect(self, target: str, port: int = 22) -> Dict[str, any]:
        """
        执行系统检测 - 基于证据权重累加
        优先级: SSH → HTTPS → IIS → 证据冲突分析
        """
        self._log(f"开始检测目标: {target}")
        
        result = {
            'target': target,
            'os_type': 'Unknown',
            'os_version': '未知',
            'confidence': 0,
            'fingerprint_level': 'weak',
            'detection_method': '证据权重累加',
            'details': {}
        }
        
        # 1. 检查主机是否在线
        if not self._ping_host(target):
            self._log(f"主机 {target} 无法访问")
            result['details']['online'] = False
            return result
        
        result['details']['online'] = True
        self._log("主机在线")
        
        # 2. 创建证据收集器
        ev = Evidence()
        
        # 3. 收集证据 - 按重要性排序
        
        # 核心证据（高权重）
        self.check_ssh(target, ev)                 # SSH - Linux最准确
        self.check_https_server(target, ev)        # HTTPS - IIS检测
        self.check_http_server(target, ev, 80, "HTTP")  # HTTP - 辅助
        
        # Windows证据（中等权重）
        self.check_smb_presence(target, ev)        # SMB存在性
        self.check_rdp_presence(target, ev)        # RDP存在性
        self.check_windows_ports(target, ev)       # Windows特征端口
        
        # 辅助证据（低权重）
        self.check_ttl(target, ev)                 # TTL（权重+1）
        
        # 4. 证据冲突分析
        self.analyze_conflicts(ev)
        
        # 5. 计算最终结果
        best_os, best_weight = ev.get_best_os()
        total_weight = ev.get_total_weight()
        
        # 置信度 = best_weight / total_weight
        confidence = ev.calculate_confidence(best_weight, total_weight)
        fingerprint_level = ev.get_fingerprint_level()
        
        # 6. 确定最终版本
        final_version = "未知"
        if ev.versions:
            # 优先选择包含版本号的
            for v in ev.versions:
                if re.search(r'\d+\.\d+', v) or re.search(r'\d+ubuntu\d+', v):
                    final_version = v
                    break
            if final_version == "未知" and ev.versions:
                final_version = ev.versions[0]
        
        # 7. 格式化输出
        result['os_type'] = best_os
        result['os_version'] = final_version
        result['confidence'] = confidence
        result['fingerprint_level'] = fingerprint_level
        result['details']['vote_breakdown'] = ev.get_all_votes()
        result['details']['total_weight'] = total_weight
        result['details']['best_weight'] = best_weight
        result['details']['versions_found'] = ev.versions
        result['details']['evidence_details'] = ev.details
        result['details']['conflicts'] = ev.conflicts if ev.conflicts else None
        
        # 添加可读性总结
        result['details']['summary'] = []
        for os_name, weight in ev.get_all_votes().items():
            result['details']['summary'].append(f"{os_name}: 权重={weight}")
        
        if ev.conflicts:
            result['details']['conflict_warning'] = "检测到证据冲突，可能存在 WSL / Docker / 反向代理"
        
        self._log(f"检测完成: {best_os} (置信度: {confidence}%, 指纹等级: {fingerprint_level})")
        
        return result
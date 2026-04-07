import email
from email import policy
import argparse
import re
import requests
import base64
import os
import hashlib
import extract_msg

# ==========================================
# CẤU HÌNH API KEYS (Dán Key của bạn vào đây)
# ==========================================
VT_API_KEY = ""
ABUSEIPDB_KEY = "" # Đăng ký tại abuseipdb.com
URLSCAN_KEY = ""     # Đăng ký tại urlscan.io     

class SOCPhishingPro:
    def __init__(self):
        self.score = 0
        self.findings = []
        self.iocs = {"urls": [], "ips": [], "hashes": [], "domains": []}

    def defang_ioc(self, ioc):
        """Bẻ gãy liên kết (Defang) để đảm bảo an toàn khi đọc báo cáo"""
        if not ioc: return ""
        # Đổi http/https thành hxxp/hxxps và bọc dấu chấm lại
        return ioc.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

    def parse_email(self, file_path):
        ext = os.path.splitext(file_path)[1].lower()
        body = ""
        headers = ""
        sender = "Unknown"
        subject = "No Subject"

        if ext == '.msg':
            try:
                msg_obj = extract_msg.Message(file_path)
                body = msg_obj.body if msg_obj.body else ""
                headers = str(msg_obj.header)
                sender = msg_obj.sender
                subject = msg_obj.subject
            except Exception as e:
                print(f"[-] Lỗi đọc file .msg: {e}")
        else:
            with open(file_path, 'rb') as f:
                msg = email.message_from_binary_file(f, policy=policy.default)
            sender = msg.get('From', 'Unknown')
            subject = msg.get('Subject', 'No Subject')
            headers = str(msg.as_string())
            
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() in ["text/plain", "text/html"]:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body += payload.decode(errors='ignore') + " "
                    elif part.get_filename():
                        self.process_attachment(part)
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    body = payload.decode(errors='ignore')

        self.extract_iocs(body, headers)
        self.check_auth_headers(headers)
        return sender, subject, body

    def extract_iocs(self, body, headers):
        self.iocs['ips'] = list(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', body + headers)))
        self.iocs['urls'] = list(set(re.findall(r'https?://[^\s<>"]+', body)))

    def check_auth_headers(self, headers):
        headers_lower = headers.lower()
        spf_match = re.search(r'spf=(pass|fail|softfail|neutral|none)', headers_lower)
        dkim_match = re.search(r'dkim=(pass|fail|neutral|none)', headers_lower)
        dmarc_match = re.search(r'dmarc=(pass|fail|bestguesspass|none)', headers_lower)

        if spf_match:
            spf_status = spf_match.group(1)
            if spf_status == 'fail':
                self.score += 20
                self.findings.append("CẢNH BÁO SPOOFING: Kiểm tra SPF thất bại (SPF=Fail). Email bị giả mạo!")
            elif spf_status == 'softfail':
                self.score += 10
                self.findings.append("Lưu ý: SPF Softfail. Địa chỉ IP gửi không được xác thực hoàn toàn.")
        else:
            self.findings.append("Lưu ý: Không tìm thấy cấu hình SPF trong header.")

        if dkim_match and dkim_match.group(1) == 'fail':
            self.score += 20
            self.findings.append("CẢNH BÁO SPOOFING: Chữ ký DKIM không hợp lệ (DKIM=Fail).")
                
        if dmarc_match and dmarc_match.group(1) == 'fail':
            self.score += 20
            self.findings.append("CẢNH BÁO SPOOFING: DMARC Fail. Cực kỳ đáng ngờ!")

    def process_attachment(self, part):
        data = part.get_payload(decode=True)
        if not data: return
        filename = part.get_filename()
        h_sha256 = hashlib.sha256(data).hexdigest()
        self.iocs['hashes'].append({"name": filename, "sha256": h_sha256})
        
        if filename.lower().endswith(('.exe', '.vbs', '.js', '.scr', '.zip', '.rar', '.iso', '.r00', '.r01')):
            self.score += 40
            self.findings.append(f"Tệp đính kèm rủi ro cao: {filename}")

    def check_vt_hash(self, file_hash):
        if not VT_API_KEY: return "Bỏ qua"
        api_url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VT_API_KEY}
        try:
            res = requests.get(api_url, headers=headers)
            if res.status_code == 200:
                malicious = res.json()['data']['attributes']['last_analysis_stats']['malicious']
                if malicious > 0:
                    self.score += 50
                    self.findings.append(f"Phát hiện mã độc qua Hash trên VirusTotal: {file_hash}")
                    return f"NGUY HIỂM ({malicious} cảnh báo)"
            elif res.status_code == 404: return "Chưa có dữ liệu"
        except: pass
        return "Sạch"

    def check_vt_url(self, url_str):
        if not VT_API_KEY: return "Bỏ qua"
        url_id = base64.urlsafe_b64encode(url_str.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VT_API_KEY}
        try:
            res = requests.get(api_url, headers=headers)
            if res.status_code == 200:
                malicious = res.json()['data']['attributes']['last_analysis_stats']['malicious']
                if malicious > 0:
                    self.score += 50
                    # Defang luôn link trong phần finding
                    safe_url = self.defang_ioc(url_str)
                    self.findings.append(f"Phát hiện URL độc hại trên VirusTotal: {safe_url}")
                    return f"NGUY HIỂM ({malicious} cảnh báo)"
        except: pass
        return "Sạch"

    def check_abuseipdb(self, ip):
        if not ABUSEIPDB_KEY: return "Bỏ qua"
        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {'Accept': 'application/json', 'Key': ABUSEIPDB_KEY}
        params = {'ipAddress': ip, 'maxAgeInDays': '90'}
        try:
            res = requests.get(url, headers=headers, params=params)
            if res.status_code == 200:
                conf_score = res.json()['data']['abuseConfidenceScore']
                if conf_score > 50:
                    self.score += 15
                    safe_ip = self.defang_ioc(ip)
                    self.findings.append(f"Phát hiện IP độc hại trên AbuseIPDB: {safe_ip}")
                    return f"ĐỘC HẠI ({conf_score}%)"
        except: pass
        return "Sạch"

    def check_urlscan(self, url_str):
        if not URLSCAN_KEY: return {"error": "Bỏ qua"}
        headers = {'API-Key': URLSCAN_KEY, 'Content-Type': 'application/json'}
        data = {"url": url_str, "visibility": "public"}
        try:
            res = requests.post('https://urlscan.io/api/v1/scan/', headers=headers, json=data)
            if res.status_code == 200:
                return {"uuid": res.json().get('uuid'), "link": res.json().get('result')}
            elif res.status_code == 400: return {"error": "Lỗi 400"}
        except: pass
        return {"error": "Lỗi kết nối"}

    def generate_queries(self, vt_url_results, vt_hash_results):
        spl_queries = []
        kql_queries = []

        malicious_urls = [u for u, res in vt_url_results.items() if "NGUY HIỂM" in str(res)]
        malicious_hashes = [h for h, res in vt_hash_results.items() if "NGUY HIỂM" in str(res)]

        target_urls = malicious_urls if malicious_urls else self.iocs['urls'][:3]
        all_hashes = [h['sha256'] for h in self.iocs['hashes'][:3]]
        target_hashes = malicious_hashes if malicious_hashes else all_hashes

        if target_urls:
            urls_str = " OR ".join([f'url="*{u}*"' for u in target_urls])
            spl_queries.append(f"// --- Tìm kiếm URL trên Network ---\nindex=network_logs | search {urls_str}")
            kql_url_list = str(target_urls)[1:-1]
            kql_queries.append(f"// --- Tìm kiếm URL trên Network ---\nDeviceNetworkEvents | where RemoteUrl in~ ({kql_url_list})")

        if target_hashes:
            hashes_str = " OR ".join([f'hash="{h}"' for h in target_hashes])
            spl_queries.append(f"// --- Tìm kiếm File Hash trên Endpoint ---\nindex=endpoint_logs | search {hashes_str}")
            kql_hash_list = str(target_hashes)[1:-1]
            kql_queries.append(f"// --- Tìm kiếm File Hash trên Endpoint ---\nDeviceFileEvents | where SHA256 in~ ({kql_hash_list})")

        spl_final = "\n\n".join(spl_queries) if spl_queries else "index=network_logs | head 10"
        kql_final = "\n\n".join(kql_queries) if kql_queries else "DeviceNetworkEvents | limit 10"

        return spl_final, kql_final

    def run(self, file_path):
        if not os.path.exists(file_path):
            print(f"[-] Lỗi: Không tìm thấy file '{file_path}'")
            return

        print(f"\n[+] Bắt đầu phân tích: {os.path.basename(file_path)}")
        sender, subject, body = self.parse_email(file_path)
        
        print(f"[!] Đang tra cứu thông tin rủi ro qua API...")
        vt_url_results = {u: self.check_vt_url(u) for u in self.iocs['urls']}
        ip_results = {ip: self.check_abuseipdb(ip) for ip in self.iocs['ips']}
        urlscan_results = {u: self.check_urlscan(u) for u in self.iocs['urls']}
        vt_hash_results = {h['sha256']: self.check_vt_hash(h['sha256']) for h in self.iocs['hashes']}

        status = "SAFE (An toàn)"
        if self.score >= 60: status = "MALICIOUS (Độc hại)"
        elif self.score >= 30: status = "SUSPICIOUS (Đáng ngờ)"

        report_file = f"SOC_Report_{os.path.basename(file_path)}.md"
        
        spl, kql = self.generate_queries(vt_url_results, vt_hash_results)
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(f"# BÁO CÁO PHÂN TÍCH EMAIL PHISHING\n\n")
            f.write(f"## MỨC ĐỘ RỦI RO: **{status}** (Tổng điểm: {self.score})\n")
            f.write(f"- **Tên file:** `{os.path.basename(file_path)}`\n")
            f.write(f"- **Người gửi:** `{self.defang_ioc(sender)}`\n")
            f.write(f"- **Tiêu đề:** `{subject}`\n\n")
            
            f.write(f"### 1. DỮ LIỆU TRÍCH XUẤT (IOCs)\n\n")
            
            f.write(f"#### 🔗 Đường link (URLs) tìm thấy:\n")
            if not self.iocs['urls']: f.write("- *(Không có đường link nào)*\n")
            for u in self.iocs['urls']: 
                f.write(f"- **`{self.defang_ioc(u)}`**\n")
                f.write(f"  - **VirusTotal:** {vt_url_results.get(u)}\n")
                us_res = urlscan_results.get(u)
                if isinstance(us_res, dict) and "uuid" in us_res:
                    f.write(f"  - **URLScan:** [Xem chi tiết quét]({us_res['link']})\n")
                    f.write(f"    ![Screenshot](https://urlscan.io/screenshots/{us_res['uuid']}.png)\n")
            
            f.write(f"\n#### 📎 File đính kèm (Attachments):\n")
            if not self.iocs['hashes']: f.write("- *(Không có file đính kèm)*\n")
            for h in self.iocs['hashes']: 
                f.write(f"- Tên file: `{h['name']}`\n  - SHA256 Hash: `{h['sha256']}`\n")
                f.write(f"  - **VirusTotal:** {vt_hash_results.get(h['sha256'])}\n")

            f.write(f"\n#### 🌐 Địa chỉ IP tìm thấy:\n")
            if not self.iocs['ips']: f.write("- *(Không có IP)*\n")
            for ip in self.iocs['ips']: 
                f.write(f"- `{self.defang_ioc(ip)}` -> AbuseIPDB: {ip_results.get(ip)}\n")

            f.write(f"\n### 2. CẢNH BÁO RỦI RO CHI TIẾT\n")
            if not self.findings: f.write("- *(Chưa phát hiện dấu hiệu bất thường rõ ràng)*\n")
            for find in self.findings: f.write(f"- ⚠️ {find}\n")
            
            f.write(f"\n### 3. HỖ TRỢ THREAT HUNTING (Câu lệnh truy vấn)\n")
            f.write(f"*(Ghi chú: Các đường link trong câu lệnh bên dưới được giữ nguyên định dạng gốc để đảm bảo hệ thống SIEM có thể tìm kiếm chính xác)*\n")
            f.write(f"**Splunk (SPL):**\n```spl\n{spl}\n```\n\n")
            f.write(f"**Microsoft Sentinel / Defender (KQL):**\n```kql\n{kql}\n```\n")

        print(f"\n[√] HOÀN TẤT! Đã tạo báo cáo an toàn: {report_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Phishing Analyzer Pro")
    parser.add_argument('-f', '--file', required=True)
    args = parser.parse_args()
    scanner = SOCPhishingPro()
    scanner.run(args.file)
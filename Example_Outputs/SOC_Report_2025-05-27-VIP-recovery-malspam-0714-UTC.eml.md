# BÁO CÁO PHÂN TÍCH EMAIL PHISHING

## MỨC ĐỘ RỦI RO: **MALICIOUS (Độc hại)** (Tổng điểm: 170)
- **Tên file:** `2025-05-27-VIP-recovery-malspam-0714-UTC.eml`
- **Người gửi:** `"\"Turan DİNC\"" <turan[.]dinc@uyumelektrik[.]com>`
- **Tiêu đề:** `KABLO`

### 1. DỮ LIỆU TRÍCH XUẤT (IOCs)

#### 🔗 Đường link (URLs) tìm thấy:
- **`hxxp://bulv[.]no:242/A`**
  - **VirusTotal:** Sạch
- **`hxxp://www[.]uyumelektrik[.]com/`**
  - **VirusTotal:** NGUY HIỂM (1 cảnh báo)
  - **URLScan:** [Xem chi tiết quét](https://urlscan.io/result/019d65ee-eb61-767b-9b69-1353bc2284cc/)
    ![Screenshot](https://urlscan.io/screenshots/019d65ee-eb61-767b-9b69-1353bc2284cc.png)
- **`hxxps://www[.]google[.]com/url?q=hxxp://www[.]uyumelektrik[.]com/&amp;source=gmail&amp;ust=1748405195236000&amp;usg=AOvVaw07VehLbIpiABybbsY246RY`**
  - **VirusTotal:** Sạch
- **`hxxps://www[.]google[.]com/url?q=hxxp://BULV[.]NO:242/A&amp;source=gmail&amp;ust=1748405195236000&amp;usg=AOvVaw2i-ug7AWHJvWMI0xBgAatS`**
  - **VirusTotal:** Sạch

#### 📎 File đính kèm (Attachments):
- Tên file: `UYUM ELK.İNŞ Fiyat Talebi Hk... 2000 adet 2025007586311133_250527132701.r01`
  - SHA256 Hash: `263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4`
  - **VirusTotal:** NGUY HIỂM (50 cảnh báo)

#### 🌐 Địa chỉ IP tìm thấy:
- `198[.]55[.]98[.]69` -> AbuseIPDB: Sạch

### 2. CẢNH BÁO RỦI RO CHI TIẾT
- ⚠️ Tệp đính kèm rủi ro cao: UYUM ELK.İNŞ Fiyat Talebi Hk... 2000 adet 2025007586311133_250527132701.r01
- ⚠️ Lưu ý: SPF Softfail. Địa chỉ IP gửi không được xác thực hoàn toàn.
- ⚠️ CẢNH BÁO SPOOFING: DMARC Fail. Cực kỳ đáng ngờ!
- ⚠️ Phát hiện URL độc hại trên VirusTotal: hxxp://www[.]uyumelektrik[.]com/
- ⚠️ Phát hiện mã độc qua Hash trên VirusTotal: 263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4

### 3. HỖ TRỢ THREAT HUNTING (Câu lệnh truy vấn)
*(Ghi chú: Các đường link trong câu lệnh bên dưới được giữ nguyên định dạng gốc để đảm bảo hệ thống SIEM có thể tìm kiếm chính xác)*
**Splunk (SPL):**
```spl
// --- Tìm kiếm URL trên Network ---
index=network_logs | search url="*http://www.uyumelektrik.com/*"

// --- Tìm kiếm File Hash trên Endpoint ---
index=endpoint_logs | search hash="263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4"
```

**Microsoft Sentinel / Defender (KQL):**
```kql
// --- Tìm kiếm URL trên Network ---
DeviceNetworkEvents | where RemoteUrl in~ ('http://www.uyumelektrik.com/')

// --- Tìm kiếm File Hash trên Endpoint ---
DeviceFileEvents | where SHA256 in~ ('263f18680b864de7c8d5edd7622f07606205201976c755dd7fa98c80a8a770d4')
```

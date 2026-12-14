# Hướng dẫn chạy demo MemScope trên máy khác

Hướng dẫn này dành cho người chưa cài gì. Làm lần lượt từ phần A. Phần A là bắt buộc và đủ để demo các mẫu soạn sẵn. Phần B và C để demo phân tích file thật trên máy ảo, làm được phần nào thì demo phần đó. Phần nào chưa kịp làm thì mở video demo thay thế: https://www.youtube.com/watch?v=YooqxQ6jcuc

Yêu cầu máy: Windows 10/11 64 bit, tối thiểu 16 GB RAM nếu muốn chạy máy ảo, đã bật ảo hóa (Virtualization) trong BIOS.

## A. Chạy giao diện với mẫu soạn sẵn (khoảng 15 phút)

1. Cài Python 3.12: https://www.python.org/downloads/ . Lúc cài nhớ tick ô **Add python.exe to PATH**.
2. Tải code: vào https://github.com/23520366-ops/memscore , bấm **Code → Download ZIP**, giải nén ra ổ D (ví dụ `D:\memscore`).
3. Bấm đúp `run_demo.bat`. Lần đầu nó tự cài thư viện, chờ khoảng 5–10 phút (cần mạng). Xong trình duyệt tự mở http://127.0.0.1:8000 .
4. Muốn tắt thì đóng cửa sổ đen. Lần sau bấm lại `run_demo.bat` là chạy ngay.
5. Bấm đúp `tai_mau_demo.bat` để tải sẵn file mẫu sạch dùng cho phần B và C: 2 file .exe (7-Zip `7zr.exe`, `notepad++.exe`) và 3 file .apk (Coffee, Level, Dicer). Tải xong nó tự mở thư mục `samples` chứa các file này.

Cách demo:
- Trang **Windows (sạch/độc + loại)**: bấm một mẫu "Sạch" rồi một mẫu Trojan/Ransomware, so sánh bản đồ bộ nhớ (mẫu sạch không có ô đỏ, mẫu độc có ô đỏ) và phần Kết luận.
- Trang **Android: loại mã độc (RAM)**: bấm vài mẫu, chỉ ra mô hình đoán loại mã độc và độ tin cậy. Mẫu "khó" có độ tin cậy dưới 70% sẽ báo "chưa chắc chắn".
- Trang **Android: sạch hay độc**: bấm mẫu sạch và mẫu độc để xem kết quả.

## B. Phân tích APK thật trên máy ảo Android (khoảng 30–40 phút)

1. Cài Android Studio: https://developer.android.com/studio . Mở lên, vào **More Actions → SDK Manager → SDK Tools**, tick **Android SDK Command-line Tools (latest)**, bấm OK.
2. Trong thư mục code, bấm chuột phải vào chỗ trống → **Open in Terminal**, dán 2 dòng dưới rồi Enter. Lệnh này tự tải ảnh Android 14, tạo máy ảo `memscope` và lưu trạng thái sạch, mất khoảng 15–20 phút:

```powershell
$env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
.\app\.venv\Scripts\python.exe .\scripts\setup_android_emulator.py
```

3. Chạy `run_demo.bat`, vào trang **Android: loại mã độc (RAM)**, thả một file .apk trong thư mục `samples` vào ô "Phân tích tệp". Hệ thống tự bật máy ảo, cài app, cho app chạy khoảng 40 giây, đo RAM rồi ra kết quả (khoảng 1–2 phút).

## C. Phân tích file EXE thật trên máy ảo Windows (khoảng 1–1,5 tiếng, cần ổ D trống ít nhất 30 GB)

Phần này lâu nhất, chỉ làm khi còn thời gian.

1. Cài **VMware Workstation Pro** (miễn phí cho cá nhân, cần tạo tài khoản Broadcom để tải).
2. Tải ISO **Windows 11 Enterprise LTSC 2024 Evaluation** (bản English, x64) tại https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise . Giải nén nội dung ISO vào `D:\MayAo\LTSC extracted`.
3. Trong VMware tạo máy ảo mới tên `Win11-IE105`, lưu ở `D:\MayAo\Win11-IE105`: chọn **I will install the operating system later**, Windows 11 x64, RAM 4 GB, bỏ card mạng (Network Adapter → Remove), **không** thêm TPM. Tạo xong để tắt, không bật.
4. Mở Terminal trong thư mục code, dán lần lượt (mỗi lệnh chờ chạy xong mới dán lệnh sau):

```powershell
$lab = 'D:\MayAo'
$env:MEMSCOPE_VMX = Join-Path $lab 'Win11-IE105\Win11-IE105.vmx'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows_iso.ps1 -ExtractedDirectory (Join-Path $lab 'LTSC extracted') -Iso (Join-Path $lab 'win11-tu-cai.iso')
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\prepare_windows_vm.ps1 -IsoPath (Join-Path $lab 'win11-tu-cai.iso')
```

Lệnh cuối tự cài Windows trong máy ảo, cài VMware Tools và lưu trạng thái sạch, khoảng 40–60 phút, không cần bấm gì.

5. Đóng tab máy ảo trong VMware. Chạy `run_demo.bat` (lần đầu nó tự cài thêm Volatility 3), vào trang **Windows (sạch/độc + loại)**, thả một file .exe trong thư mục `samples` (ví dụ `7zr.exe`). Một lần đo mất khoảng 6 phút.

## Lưu ý hôm báo cáo

- Bật `run_demo.bat` trước giờ báo cáo 10–15 phút cho chắc.
- Đo Windows mất khoảng 6 phút: thả file trước rồi vừa trình bày vừa chờ.
- Không mở sẵn máy ảo Windows trong VMware, và chỉ để một máy ảo Android chạy, nếu không hệ thống sẽ báo lỗi.
- Nếu bước nào báo lỗi mà không kịp sửa, chuyển sang mẫu soạn sẵn và mở video YouTube ở trên.

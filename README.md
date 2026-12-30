# suricata-lab

Lab Suricata 6.0.4 trên ba VM Ubuntu dùng để quan sát lưu lượng HTTP, ghi cảnh báo IDS và chặn có chọn lọc bằng IPS inline. Lab có thêm hai phép đo mở rộng gồm phân tích PCAP tổng hợp ở kịch bản 4 và so sánh Inline Alert với Inline Drop ở thí nghiệm 2.1b.

Playbook [cai-dat.yml](cai-dat.yml) cài Web Server và Suricata trên các VM VirtualBox đã tạo. [Hướng dẫn demo](HUONG-DAN-SURICATA.md) ghi rõ các lệnh chạy trên từng console Ubuntu và các vị trí chụp minh chứng.

## Mô hình

| Máy | Vai trò | IP host-only để quản trị | IP mạng lab |
| --- | --- | --- | --- |
| Attacker | Gửi các yêu cầu HTTP thử nghiệm | `server@192.168.56.101` | LAB-A `10.10.10.10/24` |
| Suricata | Định tuyến, bắt gói IDS và xử lý IPS qua NFQUEUE 42 | `client@192.168.56.102` | LAB-A `10.10.10.1/24`, LAB-B `10.10.20.1/24` |
| Web Server | Phục vụ tệp HTTP tĩnh trên TCP 8080 | `client@192.168.56.103` | LAB-B `10.10.20.10/24` |

Ba VM có adapter NAT để tải gói và adapter host-only để quản trị. Attacker đến Web Server qua hai mạng nội bộ LAB-A và LAB-B. Suricata giữ một card trên mỗi mạng. nftables chuyển luồng HTTP hai chiều giữa hai VM đầu cuối vào NFQUEUE 42.

## Yêu cầu

- Ba VM Ubuntu 22.04 có SSH, Python 3 và tài khoản có quyền `sudo`.
- Máy điều khiển chạy Linux hoặc WSL với `ansible-core`. Xác nhận được SSH host key của cả ba VM.
- Khi clone từ GitHub, giữ `cau-hinh/` và `lab-results/` cạnh `cai-dat.yml`. Repo có sẵn các luật, service, Netplan và cấu hình Suricata mà playbook cần. Bộ bằng chứng và báo cáo được lưu trong workspace của nhóm.
- Máy Suricata cần kết nối tới kho gói Ubuntu và nguồn ET Open ở lần cài mới.

## Cài đặt

Từ thư mục dự án trên Linux hoặc WSL, kiểm tra trước rồi chạy playbook:

```bash
ansible-playbook -i localhost, cai-dat.yml --syntax-check
ansible-playbook -i localhost, cai-dat.yml --tags preflight -k -K
ansible-playbook -i localhost, cai-dat.yml --check -k -K
ansible-playbook -i localhost, cai-dat.yml -k -K
```

Ansible hỏi mật khẩu SSH và `sudo` ở terminal. Với SSH key, bỏ `-k`. Trên VM mới chưa có IP và tuyến nội bộ, thêm `-e lab_apply_network=true` vào lệnh cài để cấu hình các card LAB. Nếu IP host-only hoặc tên card khác bảng trên, sửa inventory trong `cai-dat.yml` và các tệp Netplan tương ứng trước khi chạy.

Playbook kiểm tra card mạng và tuyến, cài Web Server tĩnh, cài Suricata và ET Open khi cần, nạp luật lab, bật service IPS và xác minh NFQUEUE 42. Cuối lượt cài, Attacker kiểm tra `/ok` và `/ids-check` trả HTTP 200. Cú pháp, preflight và `--check` đã được kiểm tra trên ba VM hiện có. Quy trình cài từ VM trống chưa được kiểm thử.

## Trình diễn

| Phần | Chạy ở đâu | Yêu cầu hoặc dữ liệu | Kết quả minh chứng |
| --- | --- | --- | --- |
| 1. HTTP bình thường | Attacker và Suricata | GET `/ok` | HTTP 200. Cùng một kết nối xuất hiện trên hai card LAB của Suricata. |
| 2. IDS cảnh báo | Attacker và Suricata | GET `/ids-check` trong chế độ IDS | HTTP 200. SID `1000101` ghi `allowed`. |
| 3. IPS chặn | Attacker và Suricata | GET `/ok`, `/ids-check` và `/ips-check` trong lab gốc | Hai URL đầu trả HTTP 200. `/ips-check` hết thời gian chờ và SID `1000102` ghi `blocked`. |
| 4. Mô phỏng ngoại tuyến mở rộng | Suricata | 9 PCAP tổng hợp, gồm 100 giao dịch HTTP và 30 phiên TCP | Ba profile Custom, ET Open subset và Combined ghi lần lượt 66, 142 và 208 cảnh báo. |
| 2.1b. Chặn có chọn lọc | Cả ba VM | Cùng 100 GET ở mỗi lượt Inline Alert và Inline Drop | Inline Alert trả 100 HTTP 200. Inline Drop trả 80 HTTP 200 và ghi `blocked` cho 20/20 yêu cầu `/ids-check`. |

Ở kịch bản 4, luật SYN cảnh báo cả **10/10** phiên nhiều cổng và **10/10** phiên dồn kết nối vào một cổng. Luật tần suất đăng nhập ghi **8 cảnh báo qua 4 cụm**. Luật URI nhận diện **10/10** yêu cầu có chuỗi đánh dấu SQLi vô hại. Ba chữ ký ET Open được chọn ghi nhận thông tin HTTP về banner và User-Agent. Đây là số sự kiện, mỗi giao dịch có thể sinh nhiều cảnh báo.

Ở 2.1b, chỉ SID `1000101` cho `/ids-check` đổi từ `alert` sang `drop`. Cả hai lượt đều cho **50/50** yêu cầu hợp lệ D1–D3 nhận HTTP 200. Mỗi yêu cầu bị chặn có bản ghi EVE khớp với kết quả phía client và bằng chứng phía web. Khi trình bày, dùng biểu đồ đã thu. Chạy lại đủ hai lượt mất khoảng 42 phút, cộng thời gian khôi phục IPS.

## Đọc log và lấy minh chứng

`event_type: alert` cho biết một luật đã khớp. `alert.action: allowed` là cảnh báo đi kèm hành động cho qua. `alert.action: blocked` xác nhận Suricata đã chặn lưu lượng tương ứng. Đối chiếu SID và URI của đúng yêu cầu khi đọc EVE.

| Vị trí trong bộ lab local | Nội dung |
| --- | --- |
| `DEMO-SURICATA.txt` | Thứ tự demo và câu lệnh ngắn để trình bày. |
| `lab-results/live-evidence.log` | Log minh chứng kịch bản 1–3. |
| `lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/SLIDE_ASSETS.zip` | Biểu đồ và trích log của kịch bản 4 mở rộng. |
| `lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/LIVE_2_1B.zip` | Kết quả từng GET, bảng chỉ số, trích log, biểu đồ PNG/SVG và kiểm tra khôi phục. |
| `bao cao/` | Báo cáo Word tiếng Anh của lab và bản riêng cho kịch bản 4. |

Bảng đối chiếu `TCVN_evidence.csv` trong thư mục hai thí nghiệm mở rộng ghi mức bằng chứng của lab theo TCVN 11930:2017. Các mục về cập nhật chữ ký định kỳ cần bằng chứng riêng.

## Sửa cấu hình và khôi phục

Sửa luật HTTP gốc trong `cau-hinh/lab-http.rules`, luật mô phỏng trong `cau-hinh/lab-simulation.rules` và phạm vi NFQUEUE trong `cau-hinh/suricata-lab.nft`. Các bản Netplan và YAML Suricata nằm trong `lab-results/`. Chạy preflight và `--check` trước khi áp dụng thay đổi.

Thí nghiệm 2.1b dùng profile tạm và tự khôi phục service IPS gốc. Kiểm tra `checks/restoration.txt` trong gói kết quả để xác nhận NFQUEUE 42, checksum cấu hình và phản hồi HTTP sau khi hoàn tất.

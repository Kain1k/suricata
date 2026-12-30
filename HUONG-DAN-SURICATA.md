# Hướng dẫn chạy lại lab Suricata IDS/IPS

Mở cửa sổ của từng VM trong VirtualBox, đăng nhập Ubuntu và chạy các khối Bash trên đúng máy được ghi phía trên. Thực hiện theo thứ tự 1–4. Ca 4 đọc PCAP tổng hợp ngoại tuyến trên VM Suricata.

## Chuẩn bị

Nếu chạy lại từ đầu trên ba VM đã triển khai, bắt đầu từ mục này để kiểm tra cấu hình mạng và dịch vụ đang có. Sau đó chạy kịch bản 1 đến 4 theo thứ tự. Hướng dẫn này dùng bản mở rộng của kịch bản 4 để thuyết trình.

| VM | IP mạng lab |
| --- | --- |
| attacker | LAB-A `10.10.10.10/24` |
| Suricata | LAB-A `10.10.10.1/24`, LAB-B `10.10.20.1/24` |
| Web Server | LAB-B `10.10.20.10/24` |

### Kiểm tra cấu hình có sẵn

Trên máy Attacker:

```bash
ip -br addr
ip route get 10.10.20.10
```

Trên Web Server:

```bash
ip route get 10.10.10.10
sudo systemctl start suricata-lab-web
systemctl is-active suricata-lab-web
ls -l /var/lib/suricata-lab-www/{ok,ids-check,ips-check}
```

Trên Suricata:

```bash
ip -br addr
sysctl net.ipv4.ip_forward
suricata -V
sudo systemctl cat suricata-lab-inline
sudo suricata -T -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/lab-http.rules --init-errors-fatal
```

Máy Attacker phải đi qua `10.10.10.1`, Web Server phải có đường về qua `10.10.20.1`, `ip_forward` phải bằng `1`. Nếu thiếu cấu hình, đối chiếu các tệp Netplan trong `lab-results/`, sơ đồ địa chỉ và mục triển khai trong [tài liệu lab](tai-lieu/LAB-SURICATA.md). `suricata-lab-inline.service` và `suricata-lab-web.service` trong thư mục `cau-hinh` là bản cấu hình của hai dịch vụ. **Ảnh 1** chụp sơ đồ VirtualBox hoặc kết quả `ip` và route.

## Kịch bản 1. Lưu lượng HTTP bình thường

Trên Suricata, bắt gói ở hai interface trong nền. Trong vòng 90 giây, chuyển sang console máy Attacker và chạy lệnh HTTP bên dưới.

```bash
CAPTURE_DIR=$(mktemp -d)
sudo -v
for nic in enp0s8 enp0s9; do
  sudo -n timeout 90 tcpdump -lni "$nic" -c 3 \
    'src host 10.10.10.10 and dst host 10.10.20.10 and tcp dst port 8080' \
    > "$CAPTURE_DIR/$nic.log" 2>&1 &
done
```

Trên máy Attacker:

```bash
wget -S -T 5 -t 1 -O - http://10.10.20.10:8080/ok
printf '\nwget_exit=%s\n' "$?"
```

Quay lại console Suricata và xem hai bản bắt gói:

```bash
for nic in enp0s8 enp0s9; do
  printf '\n=== %s ===\n' "$nic"
  cat "$CAPTURE_DIR/$nic.log"
done
```

**Ảnh 2** chụp HTTP 200 và cùng một cặp IP/cổng nguồn–đích trên hai interface.

## Kịch bản 2. IDS cảnh báo và cho qua

Trên Suricata, dừng dịch vụ IPS của lab rồi chạy IDS ở chế độ bắt gói thụ động dưới một dịch vụ tạm. Giữ console này để đọc log sau khi gửi yêu cầu HTTP.

```bash
sudo systemctl stop suricata-lab-inline
IDS_LOG=$(sudo mktemp -d /var/log/suricata/lab-ids-retest.XXXXXX)
IDS_UNIT="suricata-lab-ids-retest-${IDS_LOG##*.}"
sudo systemd-run --unit="$IDS_UNIT" /usr/bin/suricata --pcap=enp0s8 -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/lab-http.rules -l "$IDS_LOG" --set unix-command.enabled=no --init-errors-fatal
sudo journalctl -u "$IDS_UNIT" -f
```

Khi thấy `engine started`, nhấn `Ctrl+C` để thoát màn hình theo dõi nhật ký. IDS vẫn chạy dưới `systemd`. Trên máy Attacker:

```bash
wget -S -T 5 -t 1 -O - http://10.10.20.10:8080/ids-check
printf '\nwget_exit=%s\n' "$?"
```

Quay lại console Suricata để đọc log:

```bash
sudo grep '1000101' "$IDS_LOG/fast.log"
sudo jq -c 'select(.alert.signature_id == 1000101) | {timestamp,src_ip,dest_ip,alert,http}' "$IDS_LOG/eve.json"
```

**Ảnh 3** chụp HTTP 200 và log có SID `1000101`, `action: allowed`.

## Kịch bản 3. IPS chặn có chọn lọc

Trên Suricata:

```bash
sudo systemctl stop "$IDS_UNIT"
sudo systemctl start suricata-lab-inline
IPS_FROM=$(date -Iseconds)
for attempt in $(seq 1 60); do
  if sudo awk '$1 == 42 {found=1; print} END {exit !found}' \
    /proc/net/netfilter/nfnetlink_queue; then break; fi
  sleep 5
done
sudo awk '$1 == 42 {found=1; print} END {exit !found}' /proc/net/netfilter/nfnetlink_queue
sudo nft list table ip suricata_lab
```

Chỉ chuyển sang máy Attacker khi lệnh `awk` cuối in dòng queue `42`. Nếu hết thời gian chờ, xem `sudo journalctl -u suricata-lab-inline -n 50 --no-pager`.

```bash
for path in ok ids-check ips-check; do
  printf '\n=== %s ===\n' "$path"
  wget -S -T 5 -t 1 -O - "http://10.10.20.10:8080/$path"
  printf '\nwget_exit=%s\n' "$?"
done
```

Trên cửa sổ Suricata đã đặt `IPS_FROM`, lọc cảnh báo của lượt thử theo thời gian VM:

```bash
sudo jq -c --arg since "${IPS_FROM:0:19}" '
  select(.timestamp[0:19] >= $since) |
  select(.alert.signature_id == 1000101 or .alert.signature_id == 1000102) |
  {timestamp,src_ip,dest_ip,alert,http}
' /var/log/suricata/lab-ips/eve.json
sudo nft list table ip suricata_lab
```

**Ảnh 4** chụp HTTP 200 cho `/ok` và `/ids-check`, kết quả hết thời gian chờ của `/ips-check`, và `action: blocked` cho SID `1000102`. `wget` hết thời gian chờ chỉ là dấu hiệu phía máy khách. Bản ghi `blocked` cùng lượt thử xác nhận Suricata đã chặn.

## Kịch bản 4. Dấu hiệu tấn công mô phỏng

Thực hiện trên **VM Suricata**. Suricata đọc PCAP từ đĩa với ba bộ luật: **Custom** có ba luật của nhóm, **ET Open subset** có ba chữ ký gốc đã xác minh từ cache trên sensor, và **Combined** có cả sáu. Mỗi bộ đọc cùng **9 PCAP**, gồm **100 giao dịch HTTP và 30 phiên TCP tổng hợp**. Máy Attacker và Web Server dùng để kiểm tra trạng thái lab trước và sau. Dịch vụ IPS đang chạy trong lúc thử ngoại tuyến.

Bộ chạy đã được chép vào `~/suricata-lab` trên VM Suricata. Nếu hai thư mục `suricata-study/` và `cau-hinh/` đã có ở đó, chuyển thẳng tới lệnh chạy. Nếu VM cần chép lại và đã gắn thư mục chia sẻ `suricata` ở `/mnt/suricata`, dùng khối lệnh sau:

```bash
(
  set -e
  for file in lab-results/kich-ban-4-va-live-2.1b/{run_scenario4.sh,generate.py,run_offline.py,analyze.py} \
    cau-hinh/{generate-lab-pcaps.py,lab-simulation.rules}; do
    sudo test -s "/mnt/suricata/$file"
  done
  mkdir -p "$HOME/suricata-lab/suricata-study" "$HOME/suricata-lab/cau-hinh"
  for file in run_scenario4.sh generate.py run_offline.py analyze.py; do
    sudo cat "/mnt/suricata/lab-results/kich-ban-4-va-live-2.1b/$file" > "$HOME/suricata-lab/suricata-study/$file"
  done
  for file in generate-lab-pcaps.py lab-simulation.rules; do
    sudo cat "/mnt/suricata/cau-hinh/$file" > "$HOME/suricata-lab/cau-hinh/$file"
  done
)
```

Trên VM Suricata, từ thư mục chứa hai thư mục trên, chạy lệnh sau. Giá trị `SimpleHTTP/0.6 Python/3.10.12` là HTTP `Server` header quan sát được tại lab ngày 29/12/2026. Nếu banner ở lượt chạy mới khác, dùng giá trị thực tế từ yêu cầu `/ok` của kịch bản 1.

```bash
cd ~/suricata-lab
bash suricata-study/run_scenario4.sh 'SimpleHTTP/0.6 Python/3.10.12'
```

Lệnh sẽ in thư mục kết quả mới dưới `suricata-study/runs/`. Lượt đo **`20261229T120902Z`** đã kiểm chứng đủ 27 cặp PCAP và bộ luật, nạp luật với 0 lỗi. Một lượt chạy lại trên sensor cho năm bảng tổng hợp khớp từng trường.

| Ca mô phỏng | Kết quả dùng trong slide |
| --- | --- |
| Dò quét cổng | SID `1000103` cảnh báo **10/10** phiên nhiều cổng và **10/10** phiên dồn vào cùng một cổng. Đối chứng một kết nối là **0/10**. Luật đếm SYN theo IP nguồn. |
| Yêu cầu đăng nhập lặp lại | SID `1000104` tạo **8 cảnh báo trong 4/4 cụm**. Mười yêu cầu đơn lẻ có **0 cảnh báo**. |
| Mẫu SQLi | SID `1000105` khớp **10/10** yêu cầu chứa chuỗi đánh dấu vô hại. Mười truy vấn bình thường có **0 cảnh báo**. |

Tổng cảnh báo là **66 Custom**, **142 ET Open subset** và **208 Combined**. Các chữ ký ET đã chọn nhận diện banner HTTP và User-Agent. `allowed` là hành động dự kiến vì cả ba profile dùng luật cảnh báo trên PCAP ngoại tuyến. Khi thuyết trình, dùng hình **02** cho giới hạn của luật SYN, **04** để so sánh bộ luật và **06** cho ma trận kết quả. Hình **07** trích ba sự kiện EVE, có tên file và số dòng nguồn.

## Mở lại bằng chứng đã lưu để chụp ảnh

Nếu thư mục chia sẻ của VirtualBox đã được gắn ở `/mnt/suricata`, mở log của kịch bản 1–3 ngay trên Ubuntu. Nhấn `q` để thoát mỗi tệp.

```bash
sudo less /mnt/suricata/lab-results/live-evidence.log
```

- **Hình 1–4** lấy từ các mục Environment, Normal HTTP traffic, IDS alert và IPS blocking trong `live-evidence.log`.
- Với kịch bản 4, dùng các hình trong [bộ slide của lượt đo 9 PCAP](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/slides/index.html).

## Thí nghiệm 2.1b. So sánh Inline Alert và Inline Drop

Thí nghiệm riêng này dùng ba VM và gửi HTTP GET tới các file tĩnh trên Web Server. Hai lượt đều đi qua NFQUEUE 42. Giữa hai lượt, SID `1000101` cho `/ids-check` đổi từ `alert` sang `drop`. Các luật `1000103`–`1000105` vẫn cảnh báo như cũ. Một dòng `allowed` cho biết Suricata ghi nhận luật khớp. Để kết luận một GET bị chặn, cần bản ghi `blocked` khớp chính GET đó. Timeout chỉ là dấu hiệu phía máy khách.

Lượt `20261229T125302Z-live` ghi **100/100 HTTP 200** ở Inline Alert. Inline Drop ghi **80 HTTP 200** và **20/20 yêu cầu D6 bị chặn**, có SID `1000101` đối chiếu từng yêu cầu. Xem [hướng dẫn chạy và đọc kết quả 2.1b](lab-results/kich-ban-4-va-live-2.1b/LIVE_START.md) hoặc [gói bàn giao](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/LIVE_2_1B.zip).

Mã và kết quả của hai phần mở rộng nằm chung ở [lab-results/kich-ban-4-va-live-2.1b](lab-results/kich-ban-4-va-live-2.1b/README.md).

## Các file mới của kịch bản 4 mở rộng

| File hoặc thư mục | Nội dung |
| --- | --- |
| [SURICATA-SCENARIO-4-STUDY.docx](bao%20cao/SURICATA-SCENARIO-4-STUDY.docx) | Tài liệu Word tiếng Anh riêng cho kịch bản 4. |
| [SLIDE_ASSETS.zip](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/SLIDE_ASSETS.zip) và [slides/index.html](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/slides/index.html) | 5 biểu đồ, 1 hình trích log và chỉ mục. Mỗi hình có PNG 2560 × 1440 và SVG. |
| [START_HERE.md](lab-results/kich-ban-4-va-live-2.1b/START_HERE.md) và [DEMO.md](lab-results/kich-ban-4-va-live-2.1b/DEMO.md) | Cách tái lập, thứ tự mở hình, demo và câu hỏi vấn đáp. |
| [TCVN_evidence.csv](lab-results/kich-ban-4-va-live-2.1b/TCVN_evidence.csv) | Bảng đối chiếu TCVN với bằng chứng hiện có. |
| [run_scenario4.sh](lab-results/kich-ban-4-va-live-2.1b/run_scenario4.sh), [generate.py](lab-results/kich-ban-4-va-live-2.1b/generate.py), [run_offline.py](lab-results/kich-ban-4-va-live-2.1b/run_offline.py), [analyze.py](lab-results/kich-ban-4-va-live-2.1b/analyze.py), [check.py](lab-results/kich-ban-4-va-live-2.1b/check.py), [plot.py](lab-results/kich-ban-4-va-live-2.1b/plot.py) và [requirements.txt](lab-results/kich-ban-4-va-live-2.1b/requirements.txt) | Lệnh chạy chính, mã tạo dữ liệu, chạy Suricata, phân tích, kiểm tra và vẽ lại biểu đồ. |
| [dataset/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/dataset) | 9 PCAP, `manifest.csv`, `ground_truth.csv`, `flows.csv`, `inventory.csv` và `dataset.json`. |
| [tables/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/tables) | `detection.csv`, `tcp_control.csv`, `coverage.csv`, `rulesets.csv`, `signatures.csv` và `events.csv`. |
| [raw/offline/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/raw/offline), [config/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/config), [meta/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/meta) và [checks/](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T120902Z/checks) | Log gốc 27 lượt, các luật đã nạp, trạng thái VM trước và sau, cùng kết quả kiểm tra và chạy lại. |

## Các file mới của thí nghiệm live 2.1b

| File hoặc thư mục | Nội dung |
| --- | --- |
| [LIVE_START.md](lab-results/kich-ban-4-va-live-2.1b/LIVE_START.md) | Cách chạy lại, đọc các chỉ số và tìm minh chứng. |
| [LIVE_2_1B.zip](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/LIVE_2_1B.zip) | README, bảng chỉ số, trích log, cấu hình đã lọc, kiểm tra khôi phục và biểu đồ 03 PNG/SVG. |
| [README của lượt live](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/README.md), [bảng kết quả](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/tables) và [log gốc](lab-results/kich-ban-4-va-live-2.1b/runs/20261229T125302Z-live/raw/live) | Kết quả từng mode, liên kết tới bằng chứng từng GET và bản bắt gói ở Web Server. |
| [run_live.py](lab-results/kich-ban-4-va-live-2.1b/run_live.py), [live_client.py](lab-results/kich-ban-4-va-live-2.1b/live_client.py), [analyze_live.py](lab-results/kich-ban-4-va-live-2.1b/analyze_live.py), [report_live.py](lab-results/kich-ban-4-va-live-2.1b/report_live.py), [test_live.py](lab-results/kich-ban-4-va-live-2.1b/test_live.py) và [requirements-live.txt](lab-results/kich-ban-4-va-live-2.1b/requirements-live.txt) | Mã điều phối và khôi phục, máy khách gửi GET, xử lý bằng chứng, tạo biểu đồ/ZIP và kiểm thử. |

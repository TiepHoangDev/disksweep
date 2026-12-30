# disksweep

Công cụ dọn ổ đĩa cho Windows và Linux: quét ổ, liệt kê thứ có thể xoá, bạn tick, xác nhận, công cụ xoá rồi ghi một tệp báo cáo.
Không mục nào được tick sẵn.

![Cây thư mục](docs/images/tree.png)

## Tải về

Bản mới nhất (một tệp chạy, không cần cài):

- Windows: [disksweep.exe](https://github.com/TiepHoangDev/disksweep/releases/latest/download/disksweep.exe)
- Linux x64: [disksweep-linux-amd64](https://github.com/TiepHoangDev/disksweep/releases/latest/download/disksweep-linux-amd64)
  (`chmod +x disksweep-linux-amd64`)

Các bản cũ và mã kiểm tra `SHA256SUMS.txt`: [Releases](https://github.com/TiepHoangDev/disksweep/releases).
Windows có thể hiện cảnh báo SmartScreen vì tệp chưa ký số: bấm **More info** > **Run anyway**.

| Dọn thông minh | Xác nhận trước khi xoá |
|---|---|
| ![Dọn thông minh](docs/images/smart.png) | ![Xác nhận xoá](docs/images/confirm.png) |

## Chạy

```
bash build.sh                          # tự build: ra dist/disksweep.exe và dist/disksweep-linux-amd64
disksweep                              # mở giao diện web, quét mọi ổ cố định (Linux: /)
disksweep D:\data --top 10             # chỉ quét thư mục chỉ định
disksweep --no-scan                    # chỉ dọn thông minh (nhanh)
disksweep --dry-run                    # làm mọi bước nhưng không xoá gì
disksweep --list [--json]              # in danh sách rồi thoát
disksweep --select id1,id2 --yes       # dọn đúng các ID (lấy từ --list)
disksweep --list --elevate             # Windows: xin quyền admin để quét nhanh
```

Tuỳ chọn khác: `--addr 127.0.0.1:7788` (cố định cổng), `--no-open` (chỉ in địa chỉ), `--min-size 500MB` (ngưỡng thư mục lớn), `--report-dir <thư mục>`, `--no-elevate` (không xin quyền admin).
Đơn vị tính theo 1024 (như Windows Explorer).

## Quét nhanh (Windows, quyền admin)

Mở giao diện web thì công cụ xin quyền admin (hộp UAC) rồi đọc thẳng bảng tệp NTFS ($MFT): mỗi ổ 1,6-3,6 triệu tệp quét xong
trong vài giây (đo: C: 5,5 s, D: 3-4 s, E: 7-8 s; duyệt thư mục thường: 25 s, 11 s, 21 s). Từ chối UAC hoặc
dùng `--no-elevate` thì vẫn chạy, quét chậm, có dải thông báo và nút **Chạy lại bằng quyền admin**. Trình duyệt luôn mở bằng quyền
thường. Cửa sổ dòng lệnh quyền admin giữ địa chỉ và báo cáo; đóng nó là dừng công cụ. `--list`/`--select` chỉ xin quyền khi có
`--elevate`. Ổ không phải NTFS, ổ mạng, hoặc đọc MFT lỗi thì tự duyệt thư mục; báo cáo ghi mỗi ổ dùng cách nào và vì sao.

Số liệu khác cách duyệt thư mục:

- Tệp hardlink (pnpm, uv, WinSxS, Edge...) chỉ tính **một lần**, nên tổng nhỏ hơn và đúng dung lượng thật hơn. Dung lượng được tính
  cho một trong các thư mục cùng chứa tệp; xoá một thư mục như vậy có thể giải phóng ít hơn hoặc nhiều hơn số hiển thị.
- Thấy được thư mục mà duyệt thường bị từ chối (System Volume Information...). Tệp hệ thống của NTFS không nằm trong cây.

Đối chiếu hai cách quét (cần quyền admin): `disksweep --compare-scanners C:,D: --elevate`.

## Giao diện web

Chạy `disksweep` (hoặc bấm đúp tệp chạy): công cụ mở một máy chủ chỉ nghe trên `127.0.0.1`, in địa chỉ có kèm mã và mở trình
duyệt. Giữ cửa sổ dòng lệnh đang mở; đóng bằng nút **Thoát** hoặc `ctrl+c`.

- Mỗi ổ có một thẻ: còn trống / tổng (thanh xanh Windows, vàng khi đã dùng từ 80%, đỏ từ 90%), tiến độ khi đang quét.
- **Cây thư mục**: thư mục xếp theo dung lượng, tick được bất kỳ thư mục nào và tệp từ 50 MB (tệp nhỏ hơn gộp thành
  "N tệp khác"). Ổ nào quét xong thì duyệt và tick được ngay. Phím: `↑↓` di chuyển, `→` mở, `←` thu, phím cách tick.
  Cột "% thư mục cha" vàng từ 80%, đỏ từ 90%; dòng ổ đĩa hiện % đã dùng của ổ. Thư mục có trong Dọn thông minh có
  tên màu xanh và biểu tượng chổi.
- Công tắc **Chỉ hiện Dọn thông minh**: cây vẫn bắt đầu từ các ổ nhưng chỉ còn các mục công cụ tự tìm ra (hiện dần khi
  từng phần dò xong) và thư mục cha của chúng. Mỗi thư mục cha ghi tổng dung lượng, số mục, và có ô tick mọi mục bên
  dưới. Mục chạy bằng lệnh (Docker, nén ổ WSL, thùng rác...) nằm ở nhóm "Dọn bằng lệnh" trên cùng.
- Bấm **Xoá đã chọn** để xem lại danh sách, xác nhận, theo dõi từng bước; xong thì bấm đường dẫn báo cáo trong hộp kết quả để mở nó ở thẻ mới.

Trên máy Linux từ xa (qua SSH):

```
ssh -L 7788:127.0.0.1:7788 user@may-chu
./disksweep-linux-amd64 --addr 127.0.0.1:7788      # chạy trong phiên SSH đó, mở địa chỉ được in ra trên máy bạn
```

Địa chỉ có mã riêng cho mỗi lần chạy, không gửi cho người khác. Công cụ từ chối địa chỉ không phải loopback và mọi yêu cầu
thiếu mã hoặc đến từ trang web khác.

## Công cụ dọn được gì

- **Dọn thông minh**: Docker (build cache, image, container đã dừng, volume; cả Docker trong WSL), nén ổ ảo WSL, thùng rác,
  tệp tạm cũ hơn 7 ngày, cache của npm/pnpm/yarn/bun/pip/uv/HuggingFace/Go/NuGet/Gradle/cargo/Playwright/puppeteer,
  `node_modules` và venv Python của dự án không đổi hơn 30 ngày, `target`, `.next`, `bin`/`obj` (từ 200 MB), log journald và gói apt (Linux).
- **Cây thư mục**: bất kỳ thư mục hoặc tệp lớn nào không bị bảo vệ.

## Mức an toàn

| Mức | Nghĩa |
|---|---|
| an toàn | tệp tạm, thùng rác, build cache |
| tải lại được | cache, venv, node_modules, image không dùng: mất công tải hoặc build lại |
| MẤT DỮ LIỆU | volume Docker, thư mục bất kỳ, thư mục có `.git`: không khôi phục được |
| gián đoạn | tắt WSL để nén ổ ảo: container dừng trong lúc nén |

Có mục MẤT DỮ LIỆU hoặc gián đoạn thì phải gõ `XOA` để xác nhận. Thư mục hệ thống, thư mục người dùng, ổ ảo `.vhdx`, thư mục của
Docker... bị làm mờ và không bao giờ bị xoá. Công cụ không đi theo symlink/junction.

Lưu ý:

- Nén ổ ảo WSL cần quyền admin (hiện hộp UAC) và cần `Mount-VHD`/`Optimize-VHD` (tính năng Hyper-V của Windows). Ổ được gắn
  chỉ đọc trong lúc nén. Số giảm được là mức tối đa; thực tế thường ít hơn.
- Lúc dò, công cụ có thể khởi động WSL để đọc dung lượng Docker (container tự chạy lại theo cấu hình của chúng).
- Khi quét chậm, dung lượng có thể cao hơn thực tế vì tệp dùng chung dữ liệu (hardlink) bị tính nhiều lần.

## Báo cáo và gửi cho AI

Mỗi lần chạy ghi `disksweep-reports/<ngày-giờ>.html` (để đọc), `.md` (cùng nội dung, để gửi AI) và `.jsonl` cạnh tệp chạy (không ghi được thì vào thư mục tạm); đường dẫn
được in khi thoát. Gặp lỗi: gửi tệp `.md` cho AI (kèm `.jsonl`, và `.crash.txt` nếu có). Báo cáo chứa đường dẫn trên máy bạn,
xem lại trước khi gửi ra ngoài.

## Phát hành

CI (GitHub Actions) chạy vet, test trên Windows và Linux rồi build cho mỗi lần push và PR. Gắn tag `v*` thì CI tạo Release
kèm hai tệp chạy và `SHA256SUMS.txt`: `git tag v0.1.0 && git push origin v0.1.0`.

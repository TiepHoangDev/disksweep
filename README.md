# disksweep

Công cụ dọn ổ đĩa cho Windows và Linux: quét ổ, liệt kê thứ có thể xoá, bạn tick, xác nhận, công cụ xoá rồi ghi một tệp báo cáo.
Không mục nào được tick sẵn.

## Chạy

```
bash build.sh                          # ra dist/disksweep.exe và dist/disksweep-linux-amd64
disksweep                              # quét mọi ổ cố định (Linux: /)
disksweep D:\data --top 10             # chỉ quét thư mục chỉ định
disksweep --no-scan                    # chỉ dọn thông minh (nhanh)
disksweep --dry-run                    # làm mọi bước nhưng không xoá gì
disksweep --list [--json]              # in danh sách rồi thoát
disksweep --select id1,id2 --yes       # dọn đúng các ID (lấy từ --list)
```

Tuỳ chọn khác: `--min-size 500MB` (ngưỡng thư mục lớn), `--report-dir <thư mục>`.
Đơn vị tính theo 1024 (như Windows Explorer).

## Công cụ dọn được gì

- **Dọn thông minh**: Docker (build cache, image, container đã dừng, volume; cả Docker trong WSL), nén ổ ảo WSL, thùng rác,
  tệp tạm cũ hơn 7 ngày, cache của npm/pnpm/yarn/bun/pip/uv/HuggingFace/Go/NuGet/Gradle/cargo/Playwright/puppeteer,
  `node_modules` của dự án không đổi hơn 30 ngày, venv Python, `target`, `.next`, `bin`/`obj` (từ 200 MB), log journald và gói apt (Linux).
- **Thư mục lớn nhất**: bấm `→` để xem thư mục con và tick từng cái.

## Phím

`↑↓` hoặc `jk` di chuyển, phím cách tick, `→` mở, `←` thu, `enter` sang xác nhận, `q` thoát. Khi đang thực hiện, `ctrl+c` để huỷ.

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

- Nén ổ ảo WSL cần quyền admin (hiện hộp UAC) và cần `Optimize-VHD` (tính năng Hyper-V của Windows).
- Lúc dò, công cụ có thể khởi động WSL để đọc dung lượng Docker (container tự chạy lại theo cấu hình của chúng).
- Dung lượng ước tính có thể cao hơn thực tế khi nhiều tệp dùng chung dữ liệu (hardlink, ví dụ pnpm).

## Báo cáo và gửi cho AI

Mỗi lần chạy ghi `disksweep-reports/<ngày-giờ>.md` và `.jsonl` cạnh tệp chạy (không ghi được thì vào thư mục tạm); đường dẫn
được in khi thoát. Gặp lỗi: gửi tệp `.md` cho AI (kèm `.jsonl`, và `.crash.txt` nếu có). Báo cáo chứa đường dẫn trên máy bạn,
xem lại trước khi gửi ra ngoài.

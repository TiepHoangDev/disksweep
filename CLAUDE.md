# disksweep

Công cụ dọn ổ đĩa (Go, Windows + Linux). Xem README.md.

## Quy tắc khi sửa code

- Mọi quyết định "được xoá hay không" nằm ở MỘT hàm `protect.Check` (`internal/protect`); web và executor cùng dùng.
  `CheckEntry` chỉ dành cho mục con bên trong đích đã qua `Check`.
- Không bao giờ đi theo symlink/junction/reparse point (`sys.IsLink`), cả khi quét lẫn khi xoá.
- Mọi bước, lệnh, lỗi đều vào báo cáo (`internal/report`), giữ nguyên lỗi gốc; không nuốt lỗi. Goroutine mới phải có `recover`
  ghi vào báo cáo.
- Chữ hiển thị cho người dùng: tiếng Việt có dấu.
- Lệnh ngoài chạy qua `sys.CommandRunner` (để test không cần docker/wsl). `--dry-run` không được chạy lệnh phá huỷ.
- ID mục phải ổn định (`--select` dùng).
- Phụ thuộc: `cmd` -> `web` -> `clean` -> `detect` -> `scan`/`protect`/`report` -> `sys`.
- API web xoá được dữ liệu trên máy nên trang web khác cũng là kẻ tấn công: mọi route `/api` đi qua `guard` (Host, Origin,
  token header `X-Disksweep-Token`), chỉ nghe loopback. Client chỉ gửi ID; server tra trong danh sách/cây của chính nó, chạy
  lại `protect.Check`, một ID sai thì từ chối cả yêu cầu. Không nhận đường dẫn thô từ client để xoá.
- Giao diện `internal/web/static` là HTML/CSS/JS thuần nhúng bằng `embed`, không bước build, không emoji, không tải từ mạng.
- Kiểm tra: `go vet ./... && GOOS=linux go vet ./... && go test ./... && bash build.sh`. Không chạy thử xoá/prune thật trên máy.

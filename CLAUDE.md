# disksweep

Công cụ dọn ổ đĩa (Go, Windows + Linux). Xem README.md.

## Quy tắc khi sửa code

- Mọi quyết định "được xoá hay không" nằm ở MỘT hàm `protect.Check` (`internal/protect`); UI và executor cùng dùng.
  `CheckEntry` chỉ dành cho mục con bên trong đích đã qua `Check`.
- Không bao giờ đi theo symlink/junction/reparse point (`sys.IsLink`), cả khi quét lẫn khi xoá.
- Mọi bước, lệnh, lỗi đều vào báo cáo (`internal/report`), giữ nguyên lỗi gốc; không nuốt lỗi. Goroutine mới phải có `recover`
  ghi vào báo cáo.
- Chữ hiển thị cho người dùng: tiếng Việt có dấu.
- Lệnh ngoài chạy qua `sys.CommandRunner` (để test không cần docker/wsl). `--dry-run` không được chạy lệnh phá huỷ.
- ID mục phải ổn định (`--select` dùng).
- Phụ thuộc: `cmd` -> `ui` -> `clean` -> `detect` -> `scan`/`protect`/`report` -> `sys`.
- Kiểm tra: `go vet ./... && GOOS=linux go vet ./... && go test ./... && bash build.sh`. Không chạy thử xoá/prune thật trên máy.

package sys

import "errors"

// RunElevated is Windows only; on Linux run the program with sudo.
func RunElevated(string, []string, bool) (Process, error) {
	return nil, errors.New("chỉ tự nâng quyền trên Windows, trên Linux chạy bằng sudo")
}

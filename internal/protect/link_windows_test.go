package protect

import "os/exec"

func makeLink(target, link string) error {
	return exec.Command("cmd", "/c", "mklink", "/J", link, target).Run()
}

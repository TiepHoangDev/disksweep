package protect

import "os"

func makeLink(target, link string) error { return os.Symlink(target, link) }

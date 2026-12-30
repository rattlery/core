package claims

import "io/fs"

func SourcePropertiesFS(
	fsys fs.FS,
	dir, crate string,
	assumed, unproved []string,
) []Property {
	found := sourcedFS(fsys, dir, &target{
		library:  crate,
		tests:    nil,
		unproved: unproved,
		open:     unproved,
		axioms:   assumed,
		proved:   true,
		foreign:  false,
		root:     "",
		features: nil,
		unlisted: nil,
	})

	props, _ := qualify(found.props, found.modules, found.again)

	return props
}

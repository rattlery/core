package manifest_test

import (
	"testing"

	"github.com/rattlery/core/manifest"
)

func TestModuleNameAndAccount(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, account, module string }{
		{"rattlery/hex", "rattlery", "rtly_rattlery_hex"},
		{
			"github.com/alexvresearch/rattle-dataframe", "alexvresearch",
			"rtly_github.com_alexvresearch_rattle-dataframe",
		},
		{"git.example.org/a_b/c.d/lib", "a_b/c.d", "rtly_git.example.org_a__b_c.d_lib"},
	} {
		owner, name, err := manifest.ParseName(test.name)
		if err != nil {
			t.Fatal(test.name, err)
		}

		if got := manifest.Account(owner); got != test.account {
			t.Error(test.name, got)
		}

		if got := manifest.ModuleName(owner, name); got != test.module {
			t.Error(test.name, got)
		}
	}
}

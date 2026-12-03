module github.com/bropines/rdmcp

go 1.27.0

// Until rdcli publishes pkg/ (its stage A is local, not pushed yet), build
// against the sibling checkout. Drop this before the first release.
replace github.com/bropines/rdcli => ../rdcli

require github.com/bropines/rdcli v0.0.0-00010101000000-000000000000

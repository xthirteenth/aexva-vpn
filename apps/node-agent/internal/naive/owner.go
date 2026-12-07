package naive

import "os/user"

func lookupUser(name string) (string, error) {
	record, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	return record.Uid, nil
}

func lookupGroup(name string) (string, error) {
	record, err := user.LookupGroup(name)
	if err != nil {
		return "", err
	}
	return record.Gid, nil
}

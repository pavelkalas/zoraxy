package auth

import (
	"os"
	"testing"
)

func TestRealmLinksUseStableObjectGUIDAndRejectDuplicates(t *testing.T) {
	agent, tmpDir := newTestAuthAgent(t)
	defer os.RemoveAll(tmpDir)

	for _, username := range []string{"alice", "bob"} {
		if err := agent.CreateUserAccountFull(username, "local-secret", "", DefaultRoleName, false); err != nil {
			t.Fatal(err)
		}
	}

	link := &UserRealmLink{
		RealmID:             "ldap-test",
		DirectoryUsername:   "alice.ad",
		DirectoryObjectGUID: "00112233445566778899aabbccddeeff",
	}
	if err := agent.SetUserRealmLink("alice", link); err != nil {
		t.Fatal(err)
	}

	localUsername, found, err := agent.FindUserByRealmIdentity("ldap-test", link.DirectoryObjectGUID, "renamed.ad")
	if err != nil {
		t.Fatal(err)
	}
	if localUsername != "alice" || found == nil {
		t.Fatalf("stable directory identity did not resolve: local=%q link=%+v", localUsername, found)
	}

	err = agent.SetUserRealmLink("bob", &UserRealmLink{
		RealmID:             "ldap-test",
		DirectoryUsername:   "different-name",
		DirectoryObjectGUID: link.DirectoryObjectGUID,
	})
	if err == nil {
		t.Fatal("one directory identity must not be linked to two local users")
	}
}

func TestRealmLinkLegacyUsernameFallback(t *testing.T) {
	agent, tmpDir := newTestAuthAgent(t)
	defer os.RemoveAll(tmpDir)
	if err := agent.CreateUserAccountFull("legacy", "local-secret", "", DefaultRoleName, false); err != nil {
		t.Fatal(err)
	}
	if err := agent.SetUserRealmLink("legacy", &UserRealmLink{
		RealmID:           "ldap-test",
		DirectoryUsername: "legacy.ad",
	}); err != nil {
		t.Fatal(err)
	}

	localUsername, found, err := agent.FindUserByRealmIdentity("ldap-test", "00112233445566778899aabbccddeeff", "legacy.ad")
	if err != nil {
		t.Fatal(err)
	}
	if localUsername != "legacy" || found == nil {
		t.Fatalf("legacy username mapping did not resolve: local=%q link=%+v", localUsername, found)
	}
}

package auth

import (
	"encoding/hex"
	"errors"
	"strings"
)

type UserRealmLink struct {
	RealmID             string `json:"realmID"`
	DirectoryUsername   string `json:"directoryUsername"`
	DirectoryObjectGUID string `json:"directoryObjectGUID,omitempty"`
}

func userRealmLinkKey(username string) string {
	return "realm-link/" + username
}

func (a *AuthAgent) GetUserRealmLink(username string) (*UserRealmLink, error) {
	if !a.Database.KeyExists("auth", userRealmLinkKey(username)) {
		return nil, nil
	}
	var link UserRealmLink
	if err := a.Database.Read("auth", userRealmLinkKey(username), &link); err != nil {
		return nil, err
	}
	return &link, nil
}

func (a *AuthAgent) SetUserRealmLink(username string, link *UserRealmLink) error {
	if !a.UserExists(username) {
		return errors.New("user does not exist")
	}
	if link == nil || strings.TrimSpace(link.RealmID) == "" {
		if a.Database.KeyExists("auth", userRealmLinkKey(username)) {
			return a.Database.Delete("auth", userRealmLinkKey(username))
		}
		return nil
	}

	link.RealmID = strings.TrimSpace(link.RealmID)
	link.DirectoryUsername = strings.TrimSpace(link.DirectoryUsername)
	if link.DirectoryUsername == "" {
		return errors.New("directory username is required")
	}
	link.DirectoryObjectGUID = strings.ToLower(strings.TrimSpace(link.DirectoryObjectGUID))
	if link.DirectoryObjectGUID != "" {
		guid, err := hex.DecodeString(link.DirectoryObjectGUID)
		if err != nil || len(guid) != 16 {
			return errors.New("directory object GUID is invalid")
		}
	}
	for _, otherUsername := range a.ListUsers() {
		if otherUsername == username {
			continue
		}
		otherLink, err := a.GetUserRealmLink(otherUsername)
		if err != nil {
			return err
		}
		if otherLink == nil || !strings.EqualFold(otherLink.RealmID, link.RealmID) {
			continue
		}
		sameGUID := link.DirectoryObjectGUID != "" &&
			otherLink.DirectoryObjectGUID != "" &&
			strings.EqualFold(otherLink.DirectoryObjectGUID, link.DirectoryObjectGUID)
		legacyUsernameCollision := (link.DirectoryObjectGUID == "" || otherLink.DirectoryObjectGUID == "") &&
			strings.EqualFold(otherLink.DirectoryUsername, link.DirectoryUsername)
		if sameGUID || legacyUsernameCollision {
			return errors.New("directory account is already linked to another local user")
		}
	}
	return a.Database.Write("auth", userRealmLinkKey(username), link)
}

func (a *AuthAgent) FindUserByRealmIdentity(realmID, objectGUID, directoryUsername string) (string, *UserRealmLink, error) {
	realmID = strings.TrimSpace(realmID)
	objectGUID = strings.ToLower(strings.TrimSpace(objectGUID))
	directoryUsername = strings.TrimSpace(directoryUsername)
	if realmID == "" || (objectGUID == "" && directoryUsername == "") {
		return "", nil, errors.New("realm ID and directory identity are required")
	}

	for _, localUsername := range a.ListUsers() {
		link, err := a.GetUserRealmLink(localUsername)
		if err != nil {
			return "", nil, err
		}
		if link == nil || !strings.EqualFold(link.RealmID, realmID) {
			continue
		}
		if objectGUID != "" && link.DirectoryObjectGUID != "" &&
			strings.EqualFold(link.DirectoryObjectGUID, objectGUID) {
			return localUsername, link, nil
		}
		if link.DirectoryObjectGUID == "" && directoryUsername != "" &&
			strings.EqualFold(link.DirectoryUsername, directoryUsername) {
			return localUsername, link, nil
		}
	}
	return "", nil, nil
}

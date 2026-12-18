//go:build windows

// Package backend — Windows Credential Manager implementation.
//
// Uses the Win32 Credential Manager API (Advapi32.dll) directly via syscalls
// — no cgo, no third-party wincred library.
//
// Credentials are stored as CRED_TYPE_GENERIC entries with CRED_PERSIST_LOCAL_MACHINE
// persistence. Passwords are encoded as UTF-16LE blobs, matching how Windows
// natively encodes string credential data.
//
// Edit() opens the built-in Credential Manager UI:
//
//	control.exe /name Microsoft.CredentialManager

package backend

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32          = windows.NewLazySystemDLL("Advapi32.dll")
	procCredRead      = advapi32.NewProc("CredReadW")
	procCredWrite     = advapi32.NewProc("CredWriteW")
	procCredDelete    = advapi32.NewProc("CredDeleteW")
	procCredFree      = advapi32.NewProc("CredFree")
	procCredEnumerate = advapi32.NewProc("CredEnumerateW")
)

const (
	credTypeGeneric         uint32 = 1
	credPersistLocalMachine uint32 = 2

	// credEnumerateAllCredentials must be set when Filter is NULL to enumerate
	// every credential in the caller's credential set, not just the current
	// logon session's.
	credEnumerateAllCredentials uint32 = 0x1
)

// nativeCredential mirrors the CREDENTIALW struct from wincred.h.
type nativeCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        [2]uint32 // FILETIME: LowDateTime, HighDateTime
	CredentialBlobSize uint32
	CredentialBlob     unsafe.Pointer
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// CredentialManager implements Backend using the Windows Credential Manager API.
type CredentialManager struct{}

func NewCredentialManager() *CredentialManager {
	return &CredentialManager{}
}

func (c *CredentialManager) IsAvailable() error {
	if err := advapi32.Load(); err != nil {
		return &ErrUnavailable{Reason: "Windows Credential Manager unavailable: " + err.Error()}
	}
	return nil
}

func (c *CredentialManager) GetUsername(service string) (string, error) {
	cred, err := credReadW(service)
	if err != nil {
		return "", err
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	return usernameFromCred(cred), nil
}

// usernameFromCred extracts the username from a credential CredReadW has
// already returned successfully. It never manufactures *ErrNotFound: by the
// time it runs, the credential is known to exist, so there is nothing left
// to be "not found".
//
// A NULL UserName means this particular credential carries no username —
// CREDENTIALW.UserName is legitimately NULL-able for CRED_TYPE_GENERIC — not
// that nothing was found, so it maps to "", not an error. Returning
// *ErrNotFound here (as this used to do) would tell both of GetUsername's
// callers, wrongly, "there is nothing here": classifySetTarget (cmd/set.go)
// would read it as "safe to create new" and skip the overwrite
// confirmation, and classifyEraseTarget (cmd/gitcredential.go) would read
// it as "definitively absent" and let an erase for any username proceed to
// Delete, destroying a credential never shown to belong to the requesting
// user (#48, the success-path sibling of #32).
//
// "" routes correctly at both instead: classifySetTarget treats a nil
// GetUsername error as "exists" and still prompts before overwriting, and
// classifyEraseTarget compares the stored username ("") against the
// requested one and only proceeds on an exact match — it never asks
// GetUsername anything when the request carries no username
// (gitCredentialErase guards that), so this can never be misread as "erase
// authorised for the empty username".
//
// Caveat: "CredReadW succeeds while UserName is NULL" is inferred from
// CREDENTIALW's documented field semantics, not observed live against a
// real Credential Manager — keep that uncertainty in mind if this is ever
// revisited.
func usernameFromCred(cred *nativeCredential) string {
	if cred.UserName == nil {
		return ""
	}
	return windows.UTF16PtrToString(cred.UserName)
}

func (c *CredentialManager) GetPassword(service string) (string, error) {
	cred, err := credReadW(service)
	if err != nil {
		return "", err
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.CredentialBlobSize == 0 {
		return "", nil
	}
	blob := unsafe.Slice((*uint16)(cred.CredentialBlob), cred.CredentialBlobSize/2)
	return windows.UTF16ToString(blob), nil
}

func (c *CredentialManager) Add(service, account, password string) error {
	targetPtr, err := windows.UTF16PtrFromString(service)
	if err != nil {
		return err
	}
	userPtr, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	blob, err := syscall.UTF16FromString(password)
	if err != nil {
		return err
	}
	blob = blob[:len(blob)-1] // strip null terminator; CredentialBlobSize is byte count of data only

	cred := nativeCredential{
		Type:               credTypeGeneric,
		TargetName:         targetPtr,
		UserName:           userPtr,
		CredentialBlobSize: uint32(len(blob) * 2),
		Persist:            credPersistLocalMachine,
	}
	if len(blob) > 0 {
		cred.CredentialBlob = unsafe.Pointer(&blob[0])
	}

	r, _, e := procCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(blob) // prevent GC of blob backing array before syscall completes
	if r == 0 {
		return fmt.Errorf("failed to add credential for '%s': %w", service, e)
	}
	return nil
}

func (c *CredentialManager) Delete(service string) error {
	targetPtr, err := windows.UTF16PtrFromString(service)
	if err != nil {
		return err
	}
	r, _, e := procCredDelete.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
	)
	if r == 0 {
		return classifyCredError(service, "delete", e)
	}
	return nil
}

func (c *CredentialManager) Edit() error {
	return exec.Command("control.exe", "/name", "Microsoft.CredentialManager").Start()
}

func (c *CredentialManager) List() ([]string, error) {
	var count uint32
	var pCreds **nativeCredential
	r, _, e := procCredEnumerate.Call(
		0, // Filter: NULL enumerates all credentials (with the flag below)
		uintptr(credEnumerateAllCredentials),
		uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&pCreds)),
	)
	if r == 0 {
		if e == windows.ERROR_NOT_FOUND {
			return []string{}, nil
		}
		return nil, &ErrUnavailable{Reason: fmt.Sprintf("failed to enumerate credentials: %s", e)}
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(pCreds)))

	credPtrs := unsafe.Slice(pCreds, count)
	return filterGenericTargetNames(credPtrs), nil
}

const legacyGenericTargetPrefix = "LegacyGeneric:target="

// filterGenericTargetNames extracts the target (service) names of
// CRED_TYPE_GENERIC credentials, deduplicated and sorted.
func filterGenericTargetNames(creds []*nativeCredential) []string {
	names := make([]string, 0, len(creds))
	for _, cred := range creds {
		if cred.Type != credTypeGeneric || cred.TargetName == nil {
			continue
		}
		name := windows.UTF16PtrToString(cred.TargetName)
		// CredEnumerateW with CRED_ENUMERATE_ALL_CREDENTIALS reports generic
		// targets as "LegacyGeneric:target=<name>"; CredReadW and CredDeleteW
		// want the bare name (#87).
		names = append(names, strings.TrimPrefix(name, legacyGenericTargetPrefix))
	}
	return DedupeSortServices(names)
}

func credReadW(service string) (*nativeCredential, error) {
	targetPtr, err := windows.UTF16PtrFromString(service)
	if err != nil {
		return nil, err
	}
	var pcred *nativeCredential
	r, _, e := procCredRead.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&pcred)),
	)
	if r == 0 {
		return nil, classifyCredError(service, "read", e)
	}
	return pcred, nil
}

// classifyCredError maps the Win32 error from a failed CredReadW/CredDeleteW
// call into the Backend error type classifySetTarget (cmd/set.go) relies on
// to decide whether a target already exists: *ErrNotFound only for the
// confirmed ERROR_NOT_FOUND sentinel (mirroring the e == windows.ERROR_NOT_FOUND
// check List already uses against CredEnumerateW's error), and *ErrUnavailable
// for every other failure so a real error (e.g. access denied, an invalid
// logon session) surfaces as "could not tell" rather than being misread as
// "does not exist" and silently overwritten (#32, same bug class as #30).
func classifyCredError(service, op string, e error) error {
	if e == windows.ERROR_NOT_FOUND {
		return &ErrNotFound{Service: service}
	}
	return &ErrUnavailable{Reason: fmt.Sprintf("failed to %s credential for '%s': %s", op, service, e)}
}

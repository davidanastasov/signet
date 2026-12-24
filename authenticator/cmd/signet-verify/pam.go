package main

/*
#cgo LDFLAGS: -lpam
#include <stdlib.h>
#include <security/pam_appl.h>

// The conversation guard: messages are dropped, and a module that wants
// anything typed fails, whatever the PAM file says. A login password can
// therefore never stand in for a face.
static int no_input(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
	for (int i = 0; i < n; i++)
		if (msg[i]->msg_style != PAM_TEXT_INFO && msg[i]->msg_style != PAM_ERROR_MSG) {
			*(int *)data = 1;
			return PAM_CONV_ERR;
		}
	*resp = calloc(n, sizeof **resp);
	return *resp ? PAM_SUCCESS : PAM_BUF_ERR;
}

// dir is NULL for the system's PAM folders. refused is set if a module wanted typed input.
static int authenticate(const char *service, const char *user, const char *dir, int *refused) {
	const struct pam_conv conv = { no_input, refused };
	pam_handle_t *h = NULL;
	int rc = dir ? pam_start_confdir(service, user, &conv, dir, &h) : pam_start(service, user, &conv, &h);
	if (rc != PAM_SUCCESS)
		return rc;
	rc = pam_authenticate(h, PAM_DISALLOW_NULL_AUTHTOK);
	pam_end(h, rc);
	return rc;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

var errTyped = errors.New("a module asked for typed input, which is never allowed")

// authenticate runs the auth part of the PAM service "signet" for a user. dir
// replaces the system's PAM folders in tests.
func authenticate(user, dir string) error {
	service, cuser := C.CString("signet"), C.CString(user)
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(cuser))
	var cdir *C.char
	if dir != "" {
		cdir = C.CString(dir)
		defer C.free(unsafe.Pointer(cdir))
	}

	var refused C.int
	rc := C.authenticate(service, cuser, cdir, &refused)
	switch {
	case rc == C.PAM_SUCCESS:
		return nil
	case refused != 0:
		return errTyped
	}

	return fmt.Errorf("pam: %s", C.GoString(C.pam_strerror(nil, rc)))
}

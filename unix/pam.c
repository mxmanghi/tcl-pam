/*
    pam - Plaggable Authentication Modules for Tcl
    A Tcl interface to the client-side part of Linux PAM.

    Copyright (C) 2008  Alexandros Stergiakis

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

/*
 * pam.c
 *
 */

#include <string.h> // strdup
#include <stdlib.h> // calloc
#include <security/pam_appl.h>
#include <security/pam_misc.h>

#include <tcl.h>

/*
 * Function Prototypes
 */

static int PamCmd(ClientData clientData, Tcl_Interp *interp, int objc, Tcl_Obj *CONST objv[]);

static int conversation(int num_msg, const struct pam_message **msg, struct pam_response **resp, void *appdata_ptr);

int authenticate(char *service, char *user, char *passwd);

/*
 * Function Bodies
 */

int Pam_Init(Tcl_Interp *interp) {
    if (Tcl_InitStubs(interp, "8.1", 0) == NULL) {
        return TCL_ERROR;
    }

    Tcl_CreateObjCommand(interp, "pam", PamCmd, (ClientData) NULL, NULL);

    Tcl_PkgProvide(interp, "pam", "1.1");
    return TCL_OK;
}

static int PamCmd(ClientData clientData, Tcl_Interp *interp, int objc, Tcl_Obj *CONST objv[]) {
    if (objc < 4) {
        Tcl_WrongNumArgs(interp, 1, objv, "service username password");
        return TCL_ERROR;
    }

    char *service;
    service = Tcl_GetString(objv[1]);

    char *username;
    username = Tcl_GetString(objv[2]);

    char *password;
    password = Tcl_GetString(objv[3]);

    int ret;
    ret = authenticate(service, username, password);

    switch (ret) {
        case PAM_SUCCESS:
            Tcl_SetResult(interp, "Success", TCL_STATIC);
            break;

        case PAM_ABORT:
            Tcl_SetResult(interp, "General failure.", TCL_STATIC);
            break;

        case PAM_BUF_ERR:
            Tcl_SetResult(interp, "Memory buffer error.", TCL_STATIC);
            break;

        case PAM_SYSTEM_ERR:
            Tcl_SetResult(interp, "Internal error. The implementation has a bug.", TCL_STATIC);
            return TCL_ERROR;
            break;

        case PAM_AUTH_ERR:
            Tcl_SetResult(interp, "The user was not authenticated.", TCL_STATIC);
            break;

        case PAM_CRED_INSUFFICIENT:
            Tcl_SetResult(interp, "For some reason the application does not have sufficient credentials to authenticate the user.", TCL_STATIC);
            break;

//        case PAM_AUTHINFO_UNVAIL:
//            Tcl_SetResult(interp, "The modules were not able to access the authentication information. This might be due to a network or hardware failure.", TCL_STATIC);
//            break;

        case PAM_MAXTRIES:
            Tcl_SetResult(interp, "One or more of the authentication modules has reached its limit of tries authenticating the user. Do not try again.", TCL_STATIC);
            break;

        case PAM_USER_UNKNOWN:
            Tcl_SetResult(interp, "User unknown to authentication service.", TCL_STATIC);
            break;
    }
    return TCL_OK;
}

static int conversation(int num_msg, const struct pam_message **msg, struct pam_response **resp, void *appdata_ptr) {
    /* return the supplied password back to PAM */
    *resp = calloc(num_msg, sizeof(struct pam_response));
    (*resp)[0].resp = strdup((char *) appdata_ptr);
    (*resp)[0].resp_retcode = 0;

    /* do not accept empty passwords */
    return ((*resp)[0].resp ? PAM_SUCCESS : PAM_CONV_ERR);
}

int authenticate(char *service, char *user, char *passwd) {
    struct pam_conv conv = { conversation, passwd };
    pam_handle_t *pamh = NULL;
    int ret;

    ret = pam_start(service, user, &conv, &pamh);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
       
    ret = pam_authenticate(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    if (ret != PAM_SUCCESS) {
        return ret;
    }

    ret = pam_end(pamh, 0);
    if (ret != PAM_SUCCESS) {
        return ret;
    }

    return PAM_SUCCESS;
}

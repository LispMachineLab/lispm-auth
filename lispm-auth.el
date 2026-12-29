;;; lispm-auth.el --- LispM's secrets, encrypted and opened with a password  -*- lexical-binding: t; -*-

;; Copyright (C) 2026  Ryan.K

;; Author: Ryan.K
;; URL: https://github.com/LispMachineLab/lispm-auth
;; Version: 0.2.12
;; Package-Requires: ((emacs "30.1"))
;; Keywords: tools, data
;; SPDX-License-Identifier: AGPL-3.0-or-later

;; This file is not part of GNU Emacs.

;; This program is free software; you can redistribute it and/or modify
;; it under the terms of the GNU Affero General Public License as published
;; by the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.

;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU Affero General Public License for more details.

;; You should have received a copy of the GNU Affero General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; LispM Auth is where LispM keeps the API keys its backends ask with.
;; The keys are encrypted at rest by the Common Lisp authenticated-crypto
;; service, in a store opened by a password once a session.  A key is
;; never written in plaintext: each secret is authenticated independently
;; and written in one step.  No external encryption tool is needed.
;;
;; The password does not encrypt the secrets.  It unwraps one random data
;; key, kept wrapped in a file of its own, and that key alone is what
;; memory holds while the store is open: each secret is decrypted with
;; it when it is asked for, and only then.  Changing the password rewraps
;; the data key and writes no secret again.  The store locks when it is
;; not used for `lispm-auth-auto-lock' minutes.
;;
;; Architecture:
;;
;; - `lispm-auth-service': standalone crypto service resolution,
;;   SHA256-pinned installer, USTAR archive extraction, and subprocess IPC.
;; - `lispm-auth-core': zero-UI vault core, application declarations,
;;   lock/auto-lock state machine, secret CRUD, migration, and hooks.
;; - `lispm-auth-window': optional windowed Platinum SVG dialog and
;;   standalone dialog frame management.
;; - `lispm-auth-ui': optional full-screen and terminal password page UI.
;; - `lispm-auth': public facade loading both core and UI, preserving
;;   full backwards compatibility for all public symbols.
;;
;; LispM itself keeps no store: its core says how a backend names a
;; secret, `:key (secret . ID)', and calls the functions here through
;; the hooks it documents, `lispm-secret-get-functions',
;; `lispm-secret-exists-functions' and the others beside it.  Loading
;; this file adds them.
;;
;;   (lispm-secret-get ID &optional NO-PROMPT)   a key, or nil
;;   (lispm-secret-exists-p ID)                  whether a key exists, without decrypting
;;   (lispm-secret-set ID SECRET)                keep a key
;;   (lispm-secret-delete ID)                    forget a key
;;   (lispm-secret-available-p)                  whether this store is here
;;
;; Control Panels and host environments integrate exclusively through
;; public `lispm-auth-*' functions and hooks:
;;
;;   (lispm-auth-store-exists-p)          whether a password is set
;;   (lispm-auth-locked-p)                whether the store is locked now
;;   (lispm-auth-change-password NEW)     change it for the store it opens
;;   (lispm-auth-lock)                    lock it now, forgetting the key
;;   (lispm-auth-reset-store)             delete the store after two confirmations
;;   (lispm-auth-service-program)         resolve standalone crypto executable
;;   (lispm-auth-secret-available-p)      check if crypto service is runnable
;;   (lispm-auth-started-hidden-p)        whether host frame started hidden

;;; Code:

(require 'lispm-auth-core)
(require 'lispm-auth-ui)

(provide 'lispm-auth)
;;; lispm-auth.el ends here

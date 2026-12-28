;;; lispm-auth-core.el --- Zero-UI secret vault core for LispM Auth -*- lexical-binding: t; -*-

;; Copyright (C) 2026  Ryan.K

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

;; Zero-UI encrypted secret vault core: store layout, application
;; declarations, session lock/auto-lock state machine, secret CRUD,
;; backend literal-key migration, and host-integration hooks.

;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'subr-x)
(require 'lispm-auth-service)

(declare-function lispm-backend-secret-id "lispm-settings" (name))
(declare-function lispm-settings-set "lispm-settings" (variable value &optional save))

;; LispM's own, in lispm-core.el; LispM Auth adds nothing to it, and must
;; work when LispM is not loaded.
(defvar lispm-backends)

;; Emacs', made special here so that binding it nil keeps a file's `#.'
;; forms from being evaluated when it is read.
(defvar read-eval)

;;;; Customization & public integration hooks

(defcustom lispm-auth-password-attempts 3
  "How many times a wrong password may be given before LispM Auth gives up."
  :type 'integer
  :group 'lispm-auth)

(defcustom lispm-auth-auto-lock 30
  "Minutes an open store may go unused before it locks itself.
Each secret read, stored or deleted begins the time again.  When it runs
out the data key is forgotten, and the next use asks for the password
again; nil never locks the store by itself."
  :type '(choice (const :tag "5 minutes" 5)
                 (const :tag "15 minutes" 15)
                 (const :tag "30 minutes" 30)
                 (const :tag "1 hour" 60)
                 (const :tag "4 hours" 240)
                 (const :tag "24 hours" 1440)
                 (const :tag "Never" nil))
  :group 'lispm-auth)

(defcustom lispm-auth-auto-lock-user-idle 60
  "Seconds of Emacs user inactivity required before auto-locking.
When `lispm-auth-auto-lock' expires in an interactive Emacs session while
you are actively typing or using Emacs, locking is deferred until
`current-idle-time' reaches at least this many seconds.  0 or nil
disables user-idle deferral."
  :type '(choice (integer :tag "Seconds")
                 (const :tag "Immediate" nil))
  :group 'lispm-auth)

(defconst lispm-auth-always-required '(lispm)
  "Applications that always declare that they use secrets.
A request to say otherwise is refused, and nothing of it is kept.")

(defconst lispm-auth-required-by-default '(lispm desktop)
  "Applications that declare secret use until told otherwise.
`desktop' is one of them, and Control Panels may revoke it; `lispm' is
always required, see `lispm-auth-always-required'.")

(defun lispm-auth--default-password-reader (prompt &optional confirm)
  "Read a password at PROMPT, asking twice when CONFIRM is non-nil.
Return nil in a batch Emacs instead of blocking on stdin."
  (if noninteractive
      (progn
        (message "LispM Auth: a password is needed, and this Emacs cannot ask for one")
        nil)
    (read-passwd prompt confirm)))

(defvar lispm-auth-password-function #'lispm-auth--default-password-reader
  "Function asking the user for the password.
It is called with a prompt and, non-nil, whether to ask for the
password twice, as `read-passwd' does; it returns the password, or nil
when the user gave none.  Loading `lispm-auth-ui' replaces the default
reader with the password page reader while preserving any custom value.
Tests replace it.")

(defvar lispm-auth--changing nil
  "Non-nil while asking for a password that replaces another.")

(defvar lispm-auth-password-message nil
  "Why the password is asked for again, as the password page shows it.
LispM Auth sets it before a retry after a wrong password; on the first
asking it is nil.")

(defvar lispm-auth--starting-apps nil
  "The applications whose start is opening the store, while it does.
Nil when the store is opened by asking for a secret outside a start.")

(defvar lispm-auth-page-windowed nil
  "Non-nil when every password page is drawn as a window.
That is how an application opened on its own asks for the password, in a
window rather than full-screen.")

(defvaralias 'lispm-auth--force-fullscreen 'lispm-auth-force-fullscreen)

(defvar lispm-auth-force-fullscreen nil
  "Non-nil when full-screen unlock is forced over windowed dialogs.")

(defvar lispm-auth-translate-function nil
  "Function translating user-facing messages, or nil.
Called with a message format string and optional `format' arguments,
returning the translated string.")

(defvar lispm-auth-hidden-predicate nil
  "Optional predicate returning non-nil when the host frame is hidden.
Called with no arguments.  When nil, `lispm-auth-started-hidden-p'
checks for `--lispm-hidden' in `command-line-args'.")

(defvar lispm-auth-terminal-mode-predicate nil
  "Optional predicate returning non-nil when the host runs in terminal mode.
Called with no arguments.  When non-nil, `lispm-auth-start-apps' prefers
full-screen unlock over a floating window dialog, and
`lispm-auth-unlock-window' avoids spawning a dialog frame.")

(defvar lispm-auth-screen-frame-function nil
  "Optional function returning the host's main screen frame, or nil.
Called with no arguments when positioning windowed dialogs or selecting
the target frame for full-screen unlock.")

(defvar lispm-auth-minibuffer-frame-function nil
  "Optional function returning a minibuffer window for top-level dialogs.
Called with one argument, the host screen frame (or nil).  When nil,
`lispm-auth-dialog-minibuffer-window' creates a hidden minibuffer frame.")

(defvar lispm-auth-window-sync-functions nil
  "Abnormal hook run to synchronize host window chrome for a password page.
Each function is called with one argument, the window displaying the
password page.")

(defvar lispm-auth-dialog-frame-predicate nil
  "Optional predicate returning non-nil when FRAME is already an Auth dialog.
Called with FRAME.  `lispm-auth' also checks the `lispm-auth-dialog'
frame parameter directly.")

(defvar lispm-auth-dialog-frame-parameters nil
  "Extra frame parameters merged into standalone Auth dialog frames.
Hosts may bind this to an alist of `(PARAMETER . VALUE)' pairs (for
example, to tag dialog frames with host-specific markers).")

(defvar lispm-auth-windowed-frame-predicate nil
  "Optional predicate returning non-nil when FRAME requires a windowed dialog.
Called with FRAME (for example, floating or hidden host frames).")

(defvar lispm-auth-unlock-window-function nil
  "Function implementing `lispm-auth-unlock-window', set by `lispm-auth-window'.
When nil (headless core), falls back to `lispm-auth-unlock'.")

(defvar lispm-auth-unlock-fullscreen-function nil
  "Function implementing `lispm-auth-unlock-fullscreen' (set by window UI).
When nil (headless core), falls back to `lispm-auth-unlock'.")

(defvar lispm-auth-lock-hook nil
  "Normal hook run after `lispm-auth-lock' locks the store.")

(defvar lispm-auth-auto-lock-hook nil
  "Normal hook run after `lispm-auth--auto-lock' locks an expired store.")

(defvar lispm-auth-reset-hook nil
  "Normal hook run after `lispm-auth-reset-store' deletes the native store.")

(defvar lispm-auth-confirm-reset-function #'lispm-auth--confirm-reset
  "Function confirming that the user wants to reset LispM Auth's store.
Called with no arguments by `lispm-auth-reset-store' when its CONFIRM
argument is nil; returns non-nil only when the user confirmed deleting
all encrypted secrets in the store.  Tests or hosts may replace it.")

;;;; Public host-integration helpers

(defun lispm-auth-translate (message &rest args)
  "Translate MESSAGE with ARGS using `lispm-auth-translate-function'."
  (if lispm-auth-translate-function
      (apply lispm-auth-translate-function message args)
    (apply #'format message args)))

(defalias 'lispm-auth--tr #'lispm-auth-translate)

(defun lispm-auth-started-hidden-p ()
  "Return non-nil when the host frame was started hidden out of sight."
  (if (functionp lispm-auth-hidden-predicate)
      (and (funcall lispm-auth-hidden-predicate) t)
    (and (member "--lispm-hidden" command-line-args) t)))

(defalias 'lispm-auth--started-hidden-p #'lispm-auth-started-hidden-p)

(defun lispm-auth--terminal-mode-p ()
  "Return non-nil when the host reports terminal/focus mode."
  (and (functionp lispm-auth-terminal-mode-predicate)
       (funcall lispm-auth-terminal-mode-predicate)
       t))

(defun lispm-auth--screen-frame (&optional fallback)
  "Return the host's main screen frame via `lispm-auth-screen-frame-function'.
When the hook is unset or returns nil, return FALLBACK."
  (or (and (functionp lispm-auth-screen-frame-function)
           (funcall lispm-auth-screen-frame-function))
      fallback))

;;;; Application declarations

(defvar lispm-auth--apps nil
  "The applications' declarations as read, an alist (APP . BOOLEAN).")

(defvar lispm-auth--apps-time nil
  "When `lispm-auth-apps-file' was last read, as a time value.")

(defun lispm-auth--app-symbol (app)
  "Return APP, an application, as a symbol."
  (cond ((symbolp app) app)
        ((stringp app) (intern app))
        (t (user-error "LispM Auth: %s is no application" app))))

(defun lispm-auth--read-apps (&optional force)
  "Return the applications' declarations, an alist (APP . BOOLEAN).
Read them again when FORCE is non-nil, or when the file changed since
they were read."
  (let* ((file (lispm-auth-apps-file))
         (time (and (file-exists-p file)
                    (file-attribute-modification-time (file-attributes file)))))
    (when (or force (null lispm-auth--apps) (not (time-equal-p time lispm-auth--apps-time)))
      (setq lispm-auth--apps
            (if (not (file-exists-p file))
                nil
              (condition-case err
                  (with-temp-buffer
                    (insert-file-contents file)
                    (goto-char (point-min))
                    (let* ((read-eval nil)
                           (form (read (current-buffer))))
                      (when (listp form)
                        (seq-filter (lambda (entry)
                                      (and (consp entry) (symbolp (car entry))
                                           (memq (cdr entry) '(nil t))))
                                    form))))
                (error
                 (message "LispM Auth: cannot read %s: %s"
                          file (error-message-string err))
                 nil)))
            lispm-auth--apps-time time))
    lispm-auth--apps))

(defun lispm-auth-app-requires-password-p (app)
  "Return non-nil when APP, an application, declares that it uses secrets.
APP is a symbol, such as `lispm' or `desktop'.  `lispm' always does;
`desktop' does unless Control Panels revoked it; any other application
does only when it was told to with
`lispm-auth-set-app-requires-password'."
  (let* ((app (lispm-auth--app-symbol app))
         (entry (assq app (lispm-auth--read-apps))))
    (cond ((memq app lispm-auth-always-required) t)
          (entry (and (cdr entry) t))
          (t (and (memq app lispm-auth-required-by-default) t)))))

(defun lispm-auth--write-apps (apps)
  "Write APPS, the applications' declarations, atomically."
  (let* ((directory (lispm-auth--ensure-directory))
         (file (lispm-auth-apps-file))
         (temporary (make-temp-file (expand-file-name ".apps-" directory))))
    (unwind-protect
        (progn
          (with-temp-file temporary
            (insert ";; LispM Auth: which applications declare that they use secrets.\n")
            (insert ";; `lispm' always does.  Change these in LispM's Control Panels.\n")
            (prin1 apps (current-buffer))
            (insert "\n"))
          (lispm-auth--set-file-modes temporary #o600)
          (rename-file temporary file t)
          (setq lispm-auth--apps apps
                lispm-auth--apps-time
                (file-attribute-modification-time (file-attributes file)))
          apps)
      (when (file-exists-p temporary)
        (condition-case nil
            (delete-file temporary)
          (file-error nil))))))

(defun lispm-auth-set-app-requires-password (app required)
  "Say whether APP, an application, uses secrets, and keep it for later.
APP is a symbol, such as `lispm' or `desktop'; REQUIRED non-nil means
that it declares secret use, nil that it does not.  `lispm' always
declares, so a request to say it does not is ignored.  Return the
declaration now in force."
  (let ((app (lispm-auth--app-symbol app))
        (required (and required t)))
    (cond
     ((memq app lispm-auth-always-required)
      (when (null required)
        (message "LispM always asks for the password: it cannot stop using secrets"))
      t)
     (t
      (let* ((apps (copy-sequence (lispm-auth--read-apps)))
             (cell (assq app apps)))
        (if cell
            (setcdr cell required)
          (push (cons app required) apps))
        (lispm-auth--write-apps apps)
        required)))))

;;;; Session lock & auto-lock state machine

(defvar lispm-auth--data-key nil
  "The store's data key, 32 random bytes as hex, while it is open.
The secrets are encrypted with it, and it never lies in a file in
plaintext: the file that holds it holds it wrapped by the password's
key.  nil while the store is locked, and no secret is read then.")

(defvar lispm-auth--unlocked nil
  "Non-nil while the store is open this session.")

(defvar lispm-auth--last-use nil
  "When the store was last used, as a time value, while it is open.
`lispm-auth-auto-lock' counts from it.")

(defvar lispm-auth--lock-timer nil
  "The timer that locks the store when it is not used in time, or nil.")

(defvar lispm-auth--auto-lock-notify-timer nil
  "Pending idle-tick timer running `lispm-auth-auto-lock-hook', or nil.")

(defvar lispm-auth--migrated nil
  "Non-nil once backends' literal keys were moved into the store this session.")

(defun lispm-auth--auto-lock-seconds ()
  "Return how long the store may stay unused, in seconds, or nil."
  (and lispm-auth-auto-lock (* 60 lispm-auth-auto-lock)))

(defun lispm-auth--user-idle-deferral-enabled-p ()
  "Return non-nil when interactive user-idle auto-lock deferral is active."
  (and (not noninteractive)
       (numberp lispm-auth-auto-lock-user-idle)
       (> lispm-auth-auto-lock-user-idle 0)))

(defun lispm-auth--user-idle-seconds ()
  "Return seconds since the last interactive user input event."
  (let ((idle (current-idle-time)))
    (if idle (float-time idle) 0.0)))

(defun lispm-auth--auto-lock-defer-seconds ()
  "Return seconds to defer auto-lock while the user is active, or nil."
  (when (lispm-auth--user-idle-deferral-enabled-p)
    (let ((remaining (- lispm-auth-auto-lock-user-idle
                        (lispm-auth--user-idle-seconds))))
      (and (> remaining 0) remaining))))

(defun lispm-auth--cancel-lock-timer ()
  "Stop the timer that would lock the store."
  (when (timerp lispm-auth--lock-timer)
    (cancel-timer lispm-auth--lock-timer))
  (setq lispm-auth--lock-timer nil))

(defun lispm-auth--cancel-auto-lock-notify-timer ()
  "Cancel any pending deferred auto-lock notification timer."
  (when (timerp lispm-auth--auto-lock-notify-timer)
    (cancel-timer lispm-auth--auto-lock-notify-timer))
  (setq lispm-auth--auto-lock-notify-timer nil))

(defun lispm-auth--notify-auto-lock ()
  "Notify auto-lock hooks on an event-loop turn if still locked."
  (setq lispm-auth--auto-lock-notify-timer nil)
  (when (lispm-auth-locked-p)
    (message "LispM Auth: the store is locked again")
    (run-hooks 'lispm-auth-auto-lock-hook)))

(defun lispm-auth--arm-lock-timer ()
  "Set the timer that locks the store when it is not used in time."
  (lispm-auth--cancel-lock-timer)
  (let ((seconds (lispm-auth--auto-lock-seconds)))
    (when (and seconds lispm-auth--unlocked)
      (setq lispm-auth--lock-timer
            (run-with-timer seconds nil #'lispm-auth--auto-lock)))))

(defun lispm-auth--expired-p ()
  "Return non-nil when the open store has gone unused for its time."
  (let ((seconds (lispm-auth--auto-lock-seconds)))
    (and seconds lispm-auth--last-use
         (>= (float-time (time-since lispm-auth--last-use)) seconds))))

(defun lispm-auth--auto-lock ()
  "Lock the store when `lispm-auth-auto-lock' has run out."
  (when lispm-auth--unlocked
    (cond
     ((not (lispm-auth--expired-p))
      (lispm-auth--reschedule-auto-lock))
     ((when-let* ((defer (lispm-auth--auto-lock-defer-seconds)))
        (lispm-auth--cancel-lock-timer)
        (setq lispm-auth--lock-timer
              (run-with-timer defer nil #'lispm-auth--auto-lock))
        t))
     (t
      (lispm-auth-lock)
      (message "LispM Auth: the store is locked again")
      (run-hooks 'lispm-auth-auto-lock-hook)))))

(defun lispm-auth--reschedule-auto-lock ()
  "Schedule the lock according to the time remaining since last use."
  (lispm-auth--cancel-lock-timer)
  (when-let* ((seconds (lispm-auth--auto-lock-seconds))
              (lispm-auth--unlocked)
              (lispm-auth--last-use))
    (let ((remaining (- seconds (float-time (time-since lispm-auth--last-use)))))
      (if (<= remaining 0)
          (if-let* ((defer (lispm-auth--auto-lock-defer-seconds)))
              (setq lispm-auth--lock-timer
                    (run-with-timer defer nil #'lispm-auth--auto-lock))
            (lispm-auth-lock)
            (run-hooks 'lispm-auth-auto-lock-hook))
        (setq lispm-auth--lock-timer
              (run-with-timer remaining nil #'lispm-auth--auto-lock))))))

(defun lispm-auth-set-auto-lock (minutes)
  "Set the idle lock time to MINUTES, or nil to disable it."
  (unless (or (null minutes) (and (numberp minutes) (> minutes 0)))
    (error "Auto-lock time must be positive or nil"))
  (setq lispm-auth-auto-lock minutes)
  (lispm-auth--reschedule-auto-lock))

(defun lispm-auth--touch ()
  "Note that the store was used, and begin its time again."
  (when lispm-auth--unlocked
    (lispm-auth--cancel-auto-lock-notify-timer)
    (setq lispm-auth--last-use (current-time))
    (lispm-auth--arm-lock-timer)))

(defun lispm-auth--lock-if-stale ()
  "Lock the store when its time ran out while Emacs was busy or asleep."
  (when (and lispm-auth--unlocked (lispm-auth--expired-p))
    (if-let* ((defer (lispm-auth--auto-lock-defer-seconds)))
        (unless (timerp lispm-auth--lock-timer)
          (setq lispm-auth--lock-timer
                (run-with-timer defer nil #'lispm-auth--auto-lock)))
      (lispm-auth-lock)
      ;; Defer hooks to a 0s timer so callers inside `redisplay_internal'
      ;; (such as mode-line evaluators) never launch a modal lock screen reentrantly.
      (unless (timerp lispm-auth--auto-lock-notify-timer)
        (setq lispm-auth--auto-lock-notify-timer
              (run-at-time 0 nil #'lispm-auth--notify-auto-lock))))))

(defun lispm-auth-locked-p ()
  "Return non-nil when the store is locked."
  (null lispm-auth--unlocked))

(defun lispm-auth-lock ()
  "Lock the store, forgetting its data key.
The store's files are not touched; the next use asks for the password."
  (interactive)
  (let ((was-unlocked lispm-auth--unlocked))
    (lispm-auth--cancel-lock-timer)
    (lispm-auth--cancel-auto-lock-notify-timer)
    (lispm-auth--clear-string lispm-auth--data-key)
    (setq lispm-auth--data-key nil
          lispm-auth--unlocked nil
          lispm-auth--last-use nil)
    (when was-unlocked
      (run-hooks 'lispm-auth-lock-hook))))

(defun lispm-auth--confirm-reset ()
  "Ask twice before permanently deleting LispM Auth's encrypted secrets.
Return non-nil only when the user answers `yes' and types `RESET'."
  (condition-case nil
      (let ((inhibit-message nil))
        (and (yes-or-no-p
              (concat (lispm-auth-translate
                       "Permanently delete all encrypted API keys and secrets in LispM Auth (conversations and files are untouched; keys must be entered again)?")
                      " "))
             (equal (read-string
                     (concat (lispm-auth-translate
                              "Type RESET to confirm deleting all LispM Auth secrets:")
                             " "))
                    "RESET")))
    (quit nil)))

(defun lispm-auth-reset-store (&optional confirm)
  "Permanently delete LispM Auth's native store so a new password may be set.
Conversations, files and `lispm-auth-apps-file' are left untouched, while
all encrypted API keys and secrets in `lispm-auth-native-directory' are
erased and must be entered again.  Legacy OpenPGP stores are never touched.
When CONFIRM is nil (including interactively), ask twice via
`lispm-auth-confirm-reset-function'.  Run `lispm-auth-reset-hook' after
resetting, and return t when reset or nil when cancelled."
  (interactive)
  (when (lispm-auth--legacy-store-p)
    (signal 'lispm-auth-error
            '("Unsupported legacy OpenPGP store; automatic migration is not supported. Existing files were left unchanged")))
  (if (not (or confirm (funcall lispm-auth-confirm-reset-function)))
      (progn
        (message "%s" (lispm-auth-translate "LispM Auth: store reset cancelled."))
        nil)
    (lispm-auth-lock)
    (lispm-auth--delete-native-store)
    (run-hooks 'lispm-auth-reset-hook)
    (message "%s" (lispm-auth-translate "LispM Auth: the secret store has been reset."))
    t))

(unless (featurep 'lispm-auth-core)
  (add-hook 'suspend-resume-hook #'lispm-auth--lock-if-stale))

;;;; Secret CRUD

(defun lispm-auth--read-item (id)
  "Read and decrypt secret ID from the open store, or return nil."
  (let ((file (lispm-auth--item-file id)))
    (when (file-exists-p file)
      (let* ((blob (with-temp-buffer (insert-file-contents-literally file) (buffer-string)))
             (text (lispm-auth--unhex
                    (lispm-auth--service "decrypt" lispm-auth--data-key
                                         (lispm-auth--hex (lispm-auth--id id)) blob)))
             (read-eval nil)
             (pair (car (read-from-string text))))
        (unless (and (consp pair) (equal (car pair) (lispm-auth--id id)))
          (error "LispM Auth: invalid secret"))
        (cdr pair)))))

(defun lispm-auth--get (id &optional no-touch)
  "Return the secret ID the open store keeps, or nil.
When NO-TOUCH is non-nil, do not refresh the auto-lock idle timer."
  (when lispm-auth--unlocked
    (let ((secret (lispm-auth--read-item id)))
      (unless no-touch
        (lispm-auth--touch))
      secret)))

(defun lispm-auth-has-secret-p (id)
  "Return non-nil when the open store holds an encrypted secret for ID.
Checks without decrypting the ciphertext or extending the auto-lock timer."
  (lispm-auth--lock-if-stale)
  (and lispm-auth--unlocked
       (file-regular-p (lispm-auth--item-file id))
       t))

(defun lispm-auth--set (id secret)
  "Keep SECRET as ID in the open store; return non-nil when stored."
  (unless (stringp lispm-auth--data-key)
    (user-error "LispM Auth: the store is locked"))
  (let* ((id (lispm-auth--id id))
         (file (lispm-auth--item-file id))
         (directory (lispm-auth--secrets-directory)))
    (unless (file-directory-p directory)
      (make-directory directory t)
      (lispm-auth--set-file-modes directory #o700))
    (lispm-auth--write-ciphertext
     (lispm-auth--service "encrypt" lispm-auth--data-key
                          (lispm-auth--hex id)
                          (lispm-auth--hex (lispm-auth--item-text id secret)))
     file)
    (lispm-auth--touch)
    t))

(defun lispm-auth--delete (id)
  "Remove ID from the open store; return non-nil when it was there."
  (when lispm-auth--unlocked
    (let ((file (lispm-auth--item-file id)))
      (when (file-exists-p file)
        (delete-file file)
        (lispm-auth--touch)
        t))))

;;;; Opening, unlocking & changing password

(defun lispm-auth--open (password)
  "Return the store's data key, unwrapped with PASSWORD.
Signal `lispm-auth-wrong-password' when PASSWORD is not the one.
Unsupported old stores are never migrated or overwritten."
  (lispm-auth--check-store-format)
  (lispm-auth--read-data-key password))

(defun lispm-auth--ask-password (prompt &optional confirm)
  "Ask for a password at PROMPT, twice when CONFIRM is non-nil.
Return nil without calling `lispm-auth-password-function' when
`lispm-auth--prompt-allowed-p' is nil."
  (if (lispm-auth--prompt-allowed-p)
      (if confirm
          (funcall lispm-auth-password-function prompt confirm)
        (funcall lispm-auth-password-function prompt))
    (message "LispM Auth: a password is needed, and this Emacs cannot ask for one")
    nil))

(defun lispm-auth--create ()
  "Make a store with a new password; return non-nil when it was made."
  (lispm-auth--check-store-format)
  (when (lispm-auth-store-exists-p)
    (signal 'lispm-auth-error '("A store already exists")))
  (let* ((lispm-auth-password-message nil)
         (password (lispm-auth--ask-password "New LispM password: " t)))
    (cond
     ((or (null password) (string-empty-p password))
      (message "LispM Auth: no password given, so no store was made")
      nil)
     ((string-match-p "\n" password)
      (user-error "LispM Auth: a password cannot span lines"))
     (t
      (let ((key (lispm-auth--new-data-key)))
        (condition-case err
            (progn
              (lispm-auth--write-data-key key password)
              (setq lispm-auth--data-key key
                    lispm-auth--unlocked t)
              (lispm-auth--touch)
              t)
          (error
           (lispm-auth--clear-string key)
           (signal (car err) (cdr err)))))))))

(defun lispm-auth--unlock-file ()
  "Ask for the store's password until it opens; return non-nil when it does.
The page also offers `C-p' to change the password and `C-r' to reset a
forgotten store after double confirmation and set a fresh password."
  (let ((attempt 0)
        (cancelled nil)
        (changing nil)
        (resetting nil)
        (wrong nil)
        (done nil)
        (password nil)
        (key nil)
        (lispm-auth-password-message nil))
    (while (and (not done) (not cancelled)
                (< attempt lispm-auth-password-attempts))
      (setq password (lispm-auth--ask-password "LispM password: "))
      (cond
       ((eq password 'change)
        (setq changing t
              done t))
       ((eq password 'reset)
        (if (lispm-auth-reset-store)
            (setq resetting t
                  done t)
          (setq lispm-auth-password-message nil)))
       ((or (null password) (string-empty-p password))
        (setq cancelled t))
       (t
        (condition-case nil
            (setq key (lispm-auth--open password)
                  done t)
          (lispm-auth-wrong-password
           (setq attempt (1+ attempt)
                 wrong t)
           (when (< attempt lispm-auth-password-attempts)
             (setq lispm-auth-password-message
                   (lispm-auth-translate "Wrong password.  Try again (%d of %d)."
                                         attempt lispm-auth-password-attempts))))))))
    (cond
     (resetting
      (lispm-auth--create))
     (changing
      ;; It asks for the old password first, then for the new one twice;
      ;; no password opens the store, and the start goes on as cancelled.
      (condition-case nil
          (and (lispm-auth-change-password) t)
        (user-error nil)))
     (done (setq lispm-auth--data-key key
                 lispm-auth--unlocked t)
           (lispm-auth--touch)
           t)
     ((and wrong (not cancelled))
      (user-error "LispM Auth: wrong password"))
     (t nil))))

(defun lispm-auth-unlock (&optional mode)
  "Open the store for this session, asking for its password once.
MODE may be `window' (open in a standalone dialog window, for a solo
application), `fullscreen' (open on the full-screen lock page, for the
desktop), or nil (use `lispm-auth-page-windowed').
Return non-nil when it is open, nil when the user gave no password.
Make a store with a new password when there is none yet.  Signal
`user-error' when the password given is not the store's."
  (pcase mode
    ('window (if (functionp lispm-auth-unlock-window-function)
                 (funcall lispm-auth-unlock-window-function)
               (lispm-auth-unlock)))
    ('fullscreen (if (functionp lispm-auth-unlock-fullscreen-function)
                     (funcall lispm-auth-unlock-fullscreen-function)
                   (lispm-auth-unlock)))
    (_
     (lispm-auth--check-store-format)
     (lispm-auth--lock-if-stale)
     (if (not (lispm-auth-locked-p))
         (progn (lispm-auth--touch) t)
       (let ((opened (if (lispm-auth-store-exists-p)
                         (lispm-auth--unlock-file)
                       (lispm-auth--create))))
         (when opened
           (unless lispm-auth--migrated
             (setq lispm-auth--migrated t)
             (lispm-auth--migrate))
           (setq opened t))
         opened)))))

(defun lispm-auth--prompt-allowed-p ()
  "Return non-nil when the store may ask for its password here."
  (not (and noninteractive
            (memq lispm-auth-password-function
                  '(read-passwd lispm-auth--default-password-reader
                                lispm-auth-read-password lispm-auth--read-password)))))

(defun lispm-auth--check-current-password ()
  "Ask for the password the store has, and return non-nil when it opens it.
Ask again while it is wrong, as a start does.  The store stays as it is;
the password is only tried against it."
  (let ((attempt 0)
        (message nil)
        (ok nil))
    (while (and (not ok) (< attempt lispm-auth-password-attempts))
      (let ((password (let ((lispm-auth-password-message message))
                        (lispm-auth--ask-password "LispM password: "))))
        (cond
         ((or (null password) (string-empty-p password)
              (memq password '(change reset)))
          (setq attempt lispm-auth-password-attempts))
         (t
          (condition-case nil
              (progn (lispm-auth--open password)
                     (setq ok t))
            (lispm-auth-wrong-password
             (setq attempt (1+ attempt))
             (when (< attempt lispm-auth-password-attempts)
               (setq message
                     (lispm-auth-translate "Wrong password.  Try again (%d of %d)."
                                           attempt lispm-auth-password-attempts)))))))))
    ok))

(defun lispm-auth-change-password (&optional new-password)
  "Change the password that opens the store to NEW-PASSWORD.
With NEW-PASSWORD nil, ask for a new password twice.  The store is first
opened with the password it has, asking for it even when it is open, so
that a password given wrongly changes nothing; a store not made yet is
made with the new password.  Only the data key is wrapped again: no
secret is encrypted anew.  Return non-nil when the password changed."
  (interactive)
  (lispm-auth--check-store-format)
  (let* ((store-exists (lispm-auth-store-exists-p))
         (lispm-auth--changing store-exists)
         (key nil))
    (when store-exists
      (unless (if lispm-auth--unlocked
                  (lispm-auth--check-current-password)
                (lispm-auth-unlock))
        (user-error "LispM Auth: the password was not given, so it is unchanged"))
      (setq key lispm-auth--data-key)
      (unless key
        (user-error "LispM Auth: the store is not open")))
    (let ((password (or new-password
                        (let ((lispm-auth-password-message nil))
                          (lispm-auth--ask-password "New LispM password: " t)))))
      (cond
       ((or (null password) (string-empty-p password))
        (user-error "LispM Auth: no password given, so it is unchanged"))
       ((string-match-p "\n" password)
        (user-error "LispM Auth: a password cannot span lines"))
       (t
        ;; The secrets are already encrypted with KEY; only it is rewrapped.
        (unless key
          (setq key (lispm-auth--new-data-key)))
        (lispm-auth--write-data-key key password)
        (unless lispm-auth--unlocked
          (setq lispm-auth--data-key key
                lispm-auth--unlocked t))
        (lispm-auth--touch)
        t)))))

(defun lispm-auth--ensure-open ()
  "Open the store, asking for its password, and return non-nil when it is.
An open store whose time ran out is locked before it is used again."
  (lispm-auth--lock-if-stale)
  (cond (lispm-auth--unlocked (lispm-auth--touch) t)
        ((not (lispm-auth--prompt-allowed-p)) nil)
        (t (lispm-auth-unlock))))

;;;; Moving backends' literal keys into the store

(defun lispm-auth--migrate ()
  "Move literal backend keys into the store, and save the backends.
Only keys kept as a string in `lispm-backends' move: a key from the
environment, an auth-source entry, a character's own endpoint or one
already in the store is left as it is."
  (when (and (boundp 'lispm-backends) lispm-backends
             (fboundp 'lispm-backend-secret-id))
    (let ((moved nil))
      (dolist (entry lispm-backends)
        (let* ((name (car entry))
               (backend (cdr entry))
               (key (plist-get backend :key)))
          (when (and (symbolp name)
                     (not (string-prefix-p "@" (symbol-name name)))
                     (stringp key)
                     (not (string-empty-p key))
                     (null (plist-get backend :key-env)))
            (let ((id (lispm-backend-secret-id name)))
              (condition-case err
                  (progn
                    (lispm-auth--set id key)
                    (plist-put backend :key (cons 'secret id))
                    (setq moved t))
                (error
                 (message "LispM Auth: cannot move %s's key into the store: %s"
                          name (error-message-string err))))))))
      (when moved
        (condition-case err
            (lispm-auth--save-backends)
          (error
           (message "LispM Auth: cannot save the backends: %s"
                    (error-message-string err))))))))

(defun lispm-auth--save-backends ()
  "Save `lispm-backends', so that a plaintext key leaves the Customize file."
  (cond ((fboundp 'lispm-settings-set)
         (lispm-settings-set 'lispm-backends lispm-backends t))
        ((fboundp 'customize-save-variable)
         (customize-save-variable 'lispm-backends lispm-backends))
        (t (customize-set-variable 'lispm-backends lispm-backends))))

;;;; Starting applications

(defun lispm-auth-start-apps (apps)
  "Open the store when one of APPS, applications, declares secret use.
APPS are symbols; a password is asked for once, and only when at least
one of them declares, so that an application that declares nothing
never touches the encrypted store.  When `desktop' is among APPS (or
`lispm-auth-terminal-mode-predicate' is non-nil) and Emacs was not
started hidden as a solo application, use full-screen unlock; otherwise
use windowed unlock.  Return non-nil when the store is open afterwards.
An error here is shown as a message and answers nil, so that it cannot
break the start of an application."
  (when (seq-some #'lispm-auth-app-requires-password-p apps)
    (let ((lispm-auth--starting-apps apps))
      (condition-case err
          (let ((fullscreen-p (and (or (memq 'desktop apps)
                                       (lispm-auth--terminal-mode-p))
                                   (not lispm-auth-page-windowed)
                                   (not (lispm-auth-started-hidden-p)))))
            (and (lispm-auth-unlock (if fullscreen-p 'fullscreen 'window))
                 t))
        (error
         (message "LispM Auth: %s" (error-message-string err))
         nil)))))

(defun lispm-auth-start-app (app)
  "Open the store at the start of APP, when APP declares secret use.
See `lispm-auth-start-apps'."
  (lispm-auth-start-apps (list app)))

;;;; Public secret store API & LispM secret hooks

(defun lispm-auth-secret-get (id &optional no-prompt)
  "Return the secret ID, as `lispm-secret-get-functions' asks.
NO-PROMPT non-nil asks for no password: answer nil while locked,
touch none of the encrypted data, and keep the auto-lock timer as it is."
  (lispm-auth--lock-if-stale)
  (cond
   (lispm-auth--unlocked (lispm-auth--get id no-prompt))
   (no-prompt nil)
   ((not (lispm-auth-store-exists-p)) nil)
   (t (when (lispm-auth--ensure-open)
        (lispm-auth--get id)))))

(defalias 'lispm-auth--secret-get #'lispm-auth-secret-get)

(defun lispm-auth-secret-exists-p (id)
  "Return non-nil when encrypted secret ID exists in the open store."
  (lispm-auth-has-secret-p id))

(defalias 'lispm-auth--secret-exists #'lispm-auth-secret-exists-p)

(defun lispm-auth-secret-set (id secret)
  "Keep SECRET as ID, as `lispm-secret-set-functions' asks.
Return non-nil when it was stored."
  (unless (stringp secret)
    (user-error "LispM Auth: a secret is a string"))
  (when (lispm-auth--ensure-open)
    (lispm-auth--set id secret)))

(defalias 'lispm-auth--secret-set #'lispm-auth-secret-set)

(defun lispm-auth-secret-delete (id)
  "Remove ID, as `lispm-secret-delete-functions' asks.
Return non-nil when it was there."
  (lispm-auth--lock-if-stale)
  (cond
   (lispm-auth--unlocked (lispm-auth--delete id))
   ((not (lispm-auth-store-exists-p)) nil)
   ((lispm-auth--ensure-open) (lispm-auth--delete id))))

(defalias 'lispm-auth--secret-delete #'lispm-auth-secret-delete)

(defun lispm-auth-secret-available-p ()
  "Return non-nil when LispM Auth can keep secrets here.
That is: the Common Lisp crypto service can run."
  (condition-case nil
      (let* ((program (lispm-auth-service-program))
             (key (lispm-auth--service-cache-key program)))
        (unless (equal lispm-auth--service-verified key)
          (lispm-auth--new-data-key)
          (setq lispm-auth--service-verified key))
        t)
    (lispm-auth-error nil)
    (file-error nil)))

(defalias 'lispm-auth--secret-available #'lispm-auth-secret-available-p)

(unless (featurep 'lispm-auth-core)
  (add-hook 'lispm-secret-get-functions #'lispm-auth--secret-get)
  (add-hook 'lispm-secret-exists-functions #'lispm-auth--secret-exists)
  (add-hook 'lispm-secret-set-functions #'lispm-auth--secret-set)
  (add-hook 'lispm-secret-delete-functions #'lispm-auth--secret-delete)
  (add-hook 'lispm-secret-available-functions #'lispm-auth--secret-available))

(provide 'lispm-auth-core)
;;; lispm-auth-core.el ends here

;;; lispm-auth-service.el --- Crypto service IPC and installer for LispM Auth -*- lexical-binding: t; -*-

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

;; Standalone Common Lisp crypto service resolution, SHA256-pinned
;; release installation, USTAR archive extraction, and subprocess IPC.
;; This module has zero UI dependencies.

;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'subr-x)
(require 'url)

(defgroup lispm-auth nil
  "LispM's secrets, encrypted and opened with a password."
  :group 'data
  :prefix "lispm-auth-")

(define-error 'lispm-auth-error "LispM Auth error")
(define-error 'lispm-auth-wrong-password "Wrong password" 'lispm-auth-error)
(define-error 'lispm-auth-unavailable "LispM Auth service is not available" 'lispm-auth-error)
(define-error 'lispm-auth-service-error "Crypto service rejected request" 'lispm-auth-error)
(define-error 'lispm-auth-service-auth-error "Crypto authentication failed" 'lispm-auth-service-error)

(defconst lispm-auth--package-directory
  (file-name-directory (or load-file-name buffer-file-name))
  "Directory holding LispM Auth and its Common Lisp service.")

(defconst lispm-auth-service-version "v0.2.8"
  "Fixed service release used by this client; never a moving latest URL.")

(defconst lispm-auth-service-sha256
  '(("darwin-arm64" . "883b7b863260f4c81e3739f9b0fb6948730f2c184cc614c8544b8347b2e3e4d7")
    ("linux-x86_64" . "fd974f8a1eea6a6b39c7e34e0285d1dd607e2b8ad9c952c231be6ddefb00104e")
    ("linux-arm64" . "e5d2bad8408e035fcf1956c6cc860b8857b6076d9f8960656cd9777190158677"))
  "Alist of (PLATFORM . SHA256) pins for the fixed service release.
Published assets were independently verified against the tested CI artifacts.
Never obtain trusted hashes from the same download as the executable.")

(defcustom lispm-auth-service-program nil
  "Absolute filename of the standalone LispM Auth crypto executable.
Nil uses prebuilt/<platform>/lispm-auth-service in this package, then the
fixed release installed by `lispm-auth-install-service'.  The service is
unavailable until an artifact is installed.  No PATH search,
shell, Lisp interpreter, or source-file fallback is used."
  :type '(choice (const :tag "Package executable" nil) file)
  :group 'lispm-auth)

(defcustom lispm-auth-service-directory (locate-user-emacs-file "lispm-auth-service/")
  "Directory for explicitly installed, versioned service releases.
This is separate from the encrypted store.  Loading LispM Auth never downloads."
  :type 'directory
  :group 'lispm-auth)

(defcustom lispm-auth-service-timeout 30
  "Maximum seconds for one crypto service request."
  :type 'number
  :group 'lispm-auth)

(defcustom lispm-auth-service-output-limit (* 4 1024 1024)
  "Maximum bytes accepted from the crypto service."
  :type 'integer
  :group 'lispm-auth)

(defvar lispm-auth--service-verified nil
  "Cached `(PROGRAM . MTIME)' for a verified crypto service executable.")

;;;; Low-level helpers

(defun lispm-auth--clear-string (value)
  "Overwrite string VALUE in place on a best-effort basis."
  (when (and (stringp value) (> (length value) 0) (fboundp 'clear-string))
    (condition-case nil
        (clear-string value)
      (wrong-type-argument nil)
      (args-out-of-range nil))))

(defun lispm-auth--set-file-modes (file mode)
  "Set FILE's permission bits to MODE.
On Windows, where POSIX mode bits are only partially supported, ignore
`file-error'; on POSIX platforms, propagate any failure."
  (if (eq system-type 'windows-nt)
      (condition-case nil
          (set-file-modes file mode)
        (file-error nil))
    (set-file-modes file mode)))

;;;; Platform & binary resolution

(defun lispm-auth--installed-service-directory (platform)
  "Return the fixed release installation directory for PLATFORM."
  (expand-file-name (concat lispm-auth-service-version "/" platform "/")
                    lispm-auth-service-directory))

(defun lispm-auth-service-binary-name ()
  "Return the standalone crypto service executable filename for this OS."
  (if (eq system-type 'windows-nt)
      "lispm-auth-service.exe"
    "lispm-auth-service"))

(defalias 'lispm-auth--service-binary-name #'lispm-auth-service-binary-name)

(defun lispm-auth-service-platform ()
  "Return the supported artifact platform name, or nil."
  (let ((os (pcase system-type
              ('darwin "darwin")
              ('gnu/linux "linux")
              ('windows-nt "windows")))
        (arch (cond ((string-match-p "\\`\\(?:aarch64\\|arm64\\)" system-configuration)
                     "arm64")
                    ((string-match-p "\\`x86_64" system-configuration)
                     "x86_64"))))
    (let ((platform (and os arch (concat os "-" arch))))
      (and (member platform '("darwin-arm64" "linux-arm64" "linux-x86_64"
                              "windows-x86_64" "windows-arm64"))
           platform))))

(defalias 'lispm-auth--service-platform #'lispm-auth-service-platform)

(defun lispm-auth--require-service-platform ()
  "Return the supported platform, or explain why the service is unavailable."
  (or (lispm-auth-service-platform)
      (signal 'lispm-auth-unavailable
              (list (if (and (eq system-type 'darwin)
                             (string-match-p "\\`x86_64" system-configuration))
                        "Intel macOS is no longer supported; use native ARM64 Emacs on Apple Silicon"
                      "Unsupported platform; supported platforms are macOS ARM64, Linux x86_64, Linux ARM64, Windows x86_64 and Windows ARM64")))))

(defun lispm-auth-service-program ()
  "Resolve the standalone service executable, or signal `lispm-auth-unavailable'."
  (when (and (eq system-type 'darwin)
             (string-match-p "\\`x86_64" system-configuration))
    (lispm-auth--require-service-platform))
  (let* ((binary (lispm-auth-service-binary-name))
         (program
          (or lispm-auth-service-program
              (let* ((platform (lispm-auth--require-service-platform))
                     (packaged (expand-file-name
                                (concat "prebuilt/" platform "/" binary)
                                lispm-auth--package-directory)))
                (if (file-exists-p packaged)
                    packaged
                  (expand-file-name
                   binary
                   (lispm-auth--installed-service-directory platform)))))))
    (unless (and (stringp program)
                 (file-name-absolute-p program)
                 (not (file-remote-p program))
                 (file-regular-p program)
                 (file-executable-p program))
      (signal 'lispm-auth-unavailable
              '("Install the standalone service artifact or set lispm-auth-service-program to an absolute executable path")))
    program))

(defalias 'lispm-auth--service-program #'lispm-auth-service-program)

(defun lispm-auth--service-cache-key (program)
  "Return cache key `(PROGRAM . MTIME)' for crypto service PROGRAM."
  (cons program (file-attribute-modification-time (file-attributes program))))

;;;; Pinned archive extraction & installer

(defun lispm-auth--tar-number (text)
  "Read an unsigned octal USTAR numeric field TEXT, rejecting extensions."
  (let ((number (string-trim text "[ \0]+" "[ \0]+")))
    (unless (string-match-p "\\`[0-7]+\\'" number)
      (signal 'lispm-auth-error '("Invalid service archive number")))
    (string-to-number number 8)))

(defun lispm-auth--tar-validate-header (header name seen)
  "Validate a 512-byte USTAR HEADER for entry NAME against SEEN entries."
  (unless (and (string= (substring header 257 263) "ustar\0")
               (string= (substring header 263 265) "00")
               (string-match-p "\\`\0*\\'" (substring header 345 500))
               (string-match-p "\\`[A-Za-z0-9_-][A-Za-z0-9_./+-]*\\'" name)
               (not (member name seen))
               (not (seq-some (lambda (part) (member part '("." ".." "")))
                              (split-string (string-remove-suffix "/" name) "/")))
               (memq (aref header 156) '(0 ?0 ?5)))
    (signal 'lispm-auth-error '("Unsafe service archive entry")))
  (let ((sum 0)
        (check (lispm-auth--tar-number (substring header 148 156))))
    (dotimes (i 512)
      (setq sum (+ sum (if (and (>= i 148) (< i 156)) 32 (aref header i)))))
    (unless (= sum check)
      (signal 'lispm-auth-error '("Invalid service archive checksum")))))

(defun lispm-auth--extract-service (archive directory)
  "Extract verified gzip USTAR ARCHIVE into empty DIRECTORY.
Only portable relative paths, regular files and directories are accepted.
No external archiver, symlinks, hardlinks, devices or archive extensions."
  (with-temp-buffer
    (set-buffer-multibyte nil)
    (insert-file-contents-literally archive)
    (unless (and (fboundp 'zlib-decompress-region)
                 (zlib-decompress-region (point-min) (point-max)))
      (signal 'lispm-auth-error '("Cannot decompress service archive")))
    (when (> (buffer-size) (* 128 1024 1024))
      (signal 'lispm-auth-error '("Service archive is too large")))
    (let ((position 1) (seen nil) (ended nil))
      (while (not ended)
        (when (> (+ position 511) (point-max))
          (signal 'lispm-auth-error '("Truncated service archive")))
        (let* ((header (buffer-substring position (+ position 512)))
               (name (car (split-string (substring header 0 100) "\0")))
               (size (unless (string= header (make-string 512 0))
                       (lispm-auth--tar-number (substring header 124 136)))))
          (if (null size)
              (progn
                (unless (and (>= (- (point-max) position) 1024)
                             (string-match-p "\\`\0*\\'"
                                             (buffer-substring position (point-max))))
                  (signal 'lispm-auth-error '("Invalid service archive trailer")))
                (setq ended t))
            (lispm-auth--tar-validate-header header name seen)
            (push name seen)
            (let ((file (expand-file-name name directory))
                  (start (+ position 512)))
              (when (> (+ start size) (point-max))
                (signal 'lispm-auth-error '("Truncated service archive entry")))
              (if (= (aref header 156) ?5)
                  (progn
                    (unless (zerop size)
                      (signal 'lispm-auth-error '("Invalid archive directory")))
                    (make-directory file t))
                (make-directory (file-name-directory file) t)
                (let ((coding-system-for-write 'no-conversion))
                  (write-region start (+ start size) file nil 'silent))
                (lispm-auth--set-file-modes
                 file
                 (if (equal name (lispm-auth-service-binary-name))
                     #o700
                   #o600)))
              (setq position (+ start (* 512 (/ (+ size 511) 512)))))))))))

(defun lispm-auth--download-service (url file)
  "Download HTTPS URL to FILE on explicit installation only."
  (require 'url)
  (let ((url-request-extra-headers nil)
        (url-privacy-level 'paranoid))
    (url-copy-file url file t)))

(defun lispm-auth-install-service (&optional archive)
  "Install the fixed, SHA256-pinned service for this platform.
Interactively download only after confirmation; ARCHIVE supplies a local
release archive instead.  No valid pin means no network or extraction.
An existing installation is never overwritten."
  (interactive)
  (let* ((platform (lispm-auth--require-service-platform))
         (pin (cdr (assoc platform lispm-auth-service-sha256)))
         (destination (and platform (lispm-auth--installed-service-directory platform))))
    (unless (and platform (stringp pin)
                 (string-match-p "\\`[0-9a-f]\\{64\\}\\'" pin))
      (user-error "No verified %s service release pin is published for %s"
                  lispm-auth-service-version (or platform "this platform")))
    (when (or (file-exists-p (directory-file-name destination))
              (file-symlink-p (directory-file-name destination)))
      (user-error "Service installation already exists: %s" destination))
    (when (and (not archive) (called-interactively-p 'interactive)
               (not (yes-or-no-p (format "Download LispM Auth %s service? " lispm-auth-service-version))))
      (user-error "Service installation cancelled"))
    (make-directory (file-name-directory (directory-file-name destination)) t)
    (let ((temporary (make-temp-file "lispm-auth-release-"))
          (staging (make-temp-file
                    (expand-file-name ".install-" (file-name-directory
                                                   (directory-file-name destination))) t)))
      (unwind-protect
          (progn
            (if archive
                (copy-file archive temporary t)
              (lispm-auth--download-service
               (format "https://github.com/LispMachineLab/lispm-auth/releases/download/%s/lispm-auth-service-%s-%s.tar.gz"
                       lispm-auth-service-version lispm-auth-service-version platform)
               temporary))
            (when (> (file-attribute-size (file-attributes temporary)) (* 64 1024 1024))
              (signal 'lispm-auth-error '("Service download is too large")))
            (unless (equal pin (with-temp-buffer
                                 (set-buffer-multibyte nil)
                                 (insert-file-contents-literally temporary)
                                 (secure-hash 'sha256 (current-buffer))))
              (signal 'lispm-auth-error '("Service archive SHA256 mismatch")))
            (lispm-auth--extract-service temporary staging)
            (let* ((lispm-auth-service-program
                    (expand-file-name (lispm-auth-service-binary-name) staging))
                   (probe (lispm-auth--service "random")))
              (unless (string-match-p "\\`[0-9a-f]\\{64\\}\\'" probe)
                (signal 'lispm-auth-error '("Installed service failed its probe"))))
            (rename-file staging (directory-file-name destination))
            (setq lispm-auth--service-verified nil)
            (message "LispM Auth service installed: %s" destination)
            destination)
        (delete-file temporary)
        (when (file-directory-p staging) (delete-directory staging t))))))

;;;; Subprocess IPC & hex encoding

(defun lispm-auth--service-parse-response (output)
  "Parse raw OUTPUT from the crypto service and return its hex payload."
  (cond ((equal output "error\tauth\n")
         (signal 'lispm-auth-service-auth-error nil))
        ((member output '("error\tinvalid\n" "error\tinternal\n"))
         (signal 'lispm-auth-service-error nil))
        ((and (string-match "\\`ok\t\\([0-9a-f]*\\)\n\\'" output)
              (zerop (% (length (match-string 1 output)) 2)))
         (match-string 1 output))
        (t
         (setq lispm-auth--service-verified nil)
         (signal 'lispm-auth-unavailable '("Invalid crypto service response")))))

(defun lispm-auth--service (operation &rest fields)
  "Send OPERATION and hexadecimal FIELDS to a fresh crypto process.
Return its hexadecimal result.  Never retain or display its stderr."
  (let* ((program (lispm-auth-service-program))
         (request (concat (mapconcat #'identity (cons operation fields) "\t") "\n"))
         (output "") (overflow nil) (process nil) (stderr-process nil))
    (unwind-protect
        (with-timeout (lispm-auth-service-timeout
                       (setq lispm-auth--service-verified nil)
                       (signal 'lispm-auth-unavailable '("Crypto service timed out")))
          (condition-case nil
              (progn
                (setq stderr-process
                      (make-pipe-process :name "lispm-auth-stderr" :buffer nil
                                         :noquery t :coding 'no-conversion
                                         :filter (lambda (_process _data) nil)))
                (setq process
                      (make-process
                       :name "lispm-auth-service" :buffer nil :noquery t
                       :connection-type 'pipe :coding 'no-conversion
                       :command (list program)
                       :stderr stderr-process
                       :sentinel #'ignore
                       :filter (lambda (_process data)
                                 (if (> (+ (length output) (length data))
                                        lispm-auth-service-output-limit)
                                     (setq overflow t)
                                   (setq output (concat output data))))))
                (condition-case nil
                    (progn
                      (process-send-string process request)
                      (process-send-eof process))
                  (error
                   (setq lispm-auth--service-verified nil)
                   (signal 'lispm-auth-unavailable '("Crypto service failed"))))
                (while (and (process-live-p process) (not overflow))
                  (accept-process-output process 0.1))
                ;; Drain any output delivered with process termination.
                (while (and (not overflow) (accept-process-output process 0.01)))
                (unless (and (not overflow) (eq (process-status process) 'exit)
                             (= (process-exit-status process) 0))
                  (setq lispm-auth--service-verified nil)
                  (signal 'lispm-auth-unavailable '("Crypto service failed")))
                (when (string-search "\r\n" output)
                  (let ((normalized (string-replace "\r\n" "\n" output)))
                    (lispm-auth--clear-string output)
                    (setq output normalized)))
                (lispm-auth--service-parse-response output))
            (file-error
             (setq lispm-auth--service-verified nil)
             (signal 'lispm-auth-unavailable '("Crypto service could not start")))))
      (let ((inhibit-quit t))
        (when (processp process) (delete-process process))
        (when (processp stderr-process) (delete-process stderr-process))
        (lispm-auth--clear-string request)
        (lispm-auth--clear-string output)))))

(defun lispm-auth--hex (text)
  "Encode TEXT as lowercase UTF-8 hexadecimal."
  (mapconcat (lambda (byte) (format "%02x" byte))
             (encode-coding-string text 'utf-8-unix) ""))

(defun lispm-auth--unhex (hex)
  "Decode lowercase UTF-8 hexadecimal string HEX into a string."
  (unless (and (zerop (% (length hex) 2))
               (string-match-p "\\`[0-9a-f]*\\'" hex))
    (error "LispM Auth: invalid native encoding"))
  (decode-coding-string
   (apply #'unibyte-string
          (cl-loop for i from 0 below (length hex) by 2
                   collect (string-to-number (substring hex i (+ i 2)) 16)))
   'utf-8-unix))

(defun lispm-auth--new-data-key ()
  "Request a fresh 32-byte random data key from the crypto service."
  (lispm-auth--service "random"))

;;;; Encrypted store paths & ciphertext I/O

(defcustom lispm-auth-directory (locate-user-emacs-file "lispm-auth/")
  "Directory holding LispM Auth's store and its applications' declarations.
The store is encrypted; the declarations are not secrets.  Both are
kept private to you."
  :type 'directory
  :group 'lispm-auth)

(defun lispm-auth-native-directory ()
  "Return the directory holding LispM Auth's native encrypted store."
  (expand-file-name "native/" lispm-auth-directory))

(defun lispm-auth-key-file ()
  "Return the file the store's data key is wrapped in.
The key is 32 random bytes, encrypted with the password's key; the
secrets are encrypted with it, each in a file under
`lispm-auth--secrets-directory'."
  (expand-file-name "key" (lispm-auth-native-directory)))

(defun lispm-auth--secrets-directory ()
  "Return the directory the store keeps its secrets in, one file each."
  (expand-file-name "items/" (lispm-auth-native-directory)))

(defun lispm-auth-apps-file ()
  "Return the file LispM Auth keeps its applications' declarations in."
  (expand-file-name "apps.eld" lispm-auth-directory))

(defun lispm-auth--legacy-store-p ()
  "Return non-nil if an unsupported older store is present.
Even an incomplete store or dangling symlink must not be overwritten."
  (seq-some (lambda (name)
              (let ((file (expand-file-name name lispm-auth-directory)))
                (or (file-exists-p file) (file-symlink-p file))))
            '("key.gpg" "secrets.gpg" "secrets")))

(defun lispm-auth-store-exists-p ()
  "Return non-nil when a store, including an unsupported old one, exists.
Older stores count so that creating a new store cannot hide their secrets."
  (let ((native (directory-file-name (lispm-auth-native-directory))))
    (or (file-exists-p native) (file-symlink-p native)
        (lispm-auth--legacy-store-p))))

(defun lispm-auth--ensure-directory ()
  "Create and return LispM Auth's directory, private to you."
  (let ((directory (file-name-as-directory (expand-file-name lispm-auth-directory))))
    (unless (file-directory-p directory)
      (make-directory directory t)
      (lispm-auth--set-file-modes directory #o700))
    directory))

(defun lispm-auth--delete-native-store ()
  "Remove LispM Auth's native store directory, if present."
  (let ((file-name-handler-alist nil)
        (entry (directory-file-name (lispm-auth-native-directory))))
    (cond ((or (file-symlink-p entry)
               (and (file-exists-p entry) (not (file-directory-p entry))))
           (delete-file entry))
          ((file-directory-p entry)
           (delete-directory entry t)))))

(defun lispm-auth--check-store-format ()
  "Reject an unsupported or incomplete store without changing any files."
  (unless (file-exists-p (lispm-auth-key-file))
    (cond ((lispm-auth--legacy-store-p)
           (signal 'lispm-auth-error
                   '("Unsupported legacy OpenPGP store; automatic migration is not supported. Existing files were left unchanged")))
          ((lispm-auth-store-exists-p)
           (signal 'lispm-auth-error
                   '("Incomplete native store: wrapped key is missing; run M-x lispm-auth-reset-store to reset the store"))))))

(defun lispm-auth--write-ciphertext (ciphertext file)
  "Write CIPHERTEXT to FILE in one step, readable only by you; return FILE.
A failure leaves FILE as it was."
  (let* ((directory (file-name-directory file))
         (temporary (make-temp-file
                     (expand-file-name
                      (concat "." (file-name-nondirectory file) "-")
                      directory))))
    (unwind-protect
        (progn
          (with-temp-buffer
            (set-buffer-multibyte nil)
            (insert ciphertext)
            (let ((coding-system-for-write 'no-conversion))
              (write-region (point-min) (point-max) temporary nil 'silent)))
          (lispm-auth--set-file-modes temporary #o600)
          (rename-file temporary file t)
          file)
      (when (file-exists-p temporary)
        (condition-case nil
            (delete-file temporary)
          (file-error nil))))))

(defun lispm-auth--read-data-key (password)
  "Unwrap the store's data key with PASSWORD, or signal an error."
  (let ((blob (with-temp-buffer
                (insert-file-contents-literally (lispm-auth-key-file))
                (buffer-string))))
    (unless (string-match-p "\\`4c415701[0-9a-f]\\{176\\}\\'" blob)
      (signal 'lispm-auth-error '("Invalid wrapped key")))
    (condition-case nil
        (lispm-auth--service "unwrap" blob (lispm-auth--hex password))
      ;; Authentication failure also covers an intact-looking corrupted key.
      (lispm-auth-service-auth-error (signal 'lispm-auth-wrong-password nil)))))

(defun lispm-auth--write-data-key (key password)
  "Wrap KEY with PASSWORD and write it atomically to `lispm-auth-key-file'."
  (let* ((file (lispm-auth-key-file))
         (directory (file-name-directory file))
         (new-directory (not (file-exists-p directory)))
         (wrapped (lispm-auth--service "wrap" key (lispm-auth--hex password)))
         (written nil))
    (unwind-protect
        (progn
          (make-directory directory t)
          (lispm-auth--write-ciphertext wrapped file)
          (setq written t))
      (when (and new-directory (not written) (file-directory-p directory))
        (condition-case nil
            (delete-directory directory)
          (file-error nil)))))
  t)

(defun lispm-auth--id (id)
  "Return ID, a secret's name, as the string the store keeps.
LispM names a backend's key by a symbol; a caller may write the same
name as a string, and finding the secret should not depend on which."
  (cond ((stringp id) id)
        ((symbolp id) (symbol-name id))
        (t (format "%s" id))))

(defun lispm-auth--item-file (id)
  "Return the file the secret ID is kept in, one secret to a file."
  (expand-file-name
   (concat (secure-hash 'sha256
                        (encode-coding-string (lispm-auth--id id)
                                              'utf-8-unix))
           ".gpg")
   (lispm-auth--secrets-directory)))

(defun lispm-auth--item-text (id secret)
  "Return the text the file of secret ID, holding SECRET, keeps.
The name is inside the message too, so that a file put in another's
place is not read as the secret asked for."
  (prin1-to-string (cons id secret)))

(provide 'lispm-auth-service)
;;; lispm-auth-service.el ends here

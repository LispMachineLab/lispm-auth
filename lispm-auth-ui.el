;;; lispm-auth-ui.el --- Password page UI frontend for LispM Auth -*- lexical-binding: t; -*-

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

;; Optional password page UI frontend for LispM Auth.
;; Draws full-screen graphical and terminal password pages, runs the
;; interactive event loop, and delegates windowed password dialogs to
;; `lispm-auth-window' or a host-supplied renderer hook.

;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'subr-x)
(require 'svg)
(require 'lispm-auth-core)
(require 'lispm-auth-window)

(declare-function lispm-ui-icon-file "lispm-ui-icons" (name))

;;;; Page customization & faces

(defcustom lispm-auth-page-background "#DDDDDD"
  "Background of the password page's window on a graphical display.
Platinum gray, as Mac OS 9's dialogs."
  :type 'color
  :group 'lispm-auth)

(defcustom lispm-auth-page-foreground "#000000"
  "Text color of the password page's window on a graphical display."
  :type 'color
  :group 'lispm-auth)

(defcustom lispm-auth-page-width 54
  "Width of the password page's content, in characters.
The rule under its title is eight characters narrower."
  :type 'integer
  :group 'lispm-auth)

(defcustom lispm-auth-page-logo nil
  "File of the logo the password page shows above its title.
nil means the LispM lambda that ships with LispM Auth, beside this file.
The logo is shown on a graphical display only."
  :type '(choice (const :tag "The one that ships with LispM Auth" nil)
                 file)
  :group 'lispm-auth)

(defcustom lispm-auth-page-logo-size 128
  "Width and height of the password page's logo, in pixels."
  :type 'integer
  :group 'lispm-auth)

(defcustom lispm-auth-page-field-width 30
  "Width of the password page's masked field, in characters."
  :type 'integer
  :group 'lispm-auth)

(defcustom lispm-auth-page-field-pixels 360
  "Width of the password page's field on a graphical display, in pixels."
  :type 'integer
  :group 'lispm-auth)

(defcustom lispm-auth-page-field-height 52
  "Height of the password page's field on a graphical display, in pixels."
  :type 'integer
  :group 'lispm-auth)

(defface lispm-auth-page-title
  `((t :family ,lispm-auth--sans-family :weight bold :height 3.0 :foreground "#1B1B1B"))
  "Face of the password page's title."
  :group 'lispm-auth)

(defface lispm-auth-page-tagline
  `((t :family ,lispm-auth--sans-family :slant italic :height 1.15
       :foreground "gray30"))
  "Face of the line under the password page's title."
  :group 'lispm-auth)

(defface lispm-auth-page-rule
  '((t :foreground "gray60" :height 0.9))
  "Face of the line under the password page's tagline."
  :group 'lispm-auth)

(defface lispm-auth-page-label
  `((t :family ,lispm-auth--sans-family :height 1.1 :foreground "#303030"))
  "Face of the password page's prompt above its field."
  :group 'lispm-auth)

(defface lispm-auth-page-field
  '((((background dark)) :background "white" :foreground "black"
     :height 1.15 :box (:line-width 2 :color "gray25"))
    (((background light)) :background "white" :foreground "black"
     :height 1.15 :box (:line-width 2 :color "gray25"))
    (t :inverse-video t))
  "Face of the password page's masked password field."
  :group 'lispm-auth)

(defface lispm-auth-page-error
  '((t :foreground "red3" :weight bold))
  "Face of the password page's message about a wrong password."
  :group 'lispm-auth)

(defface lispm-auth-page-hint
  `((t :family ,lispm-auth--sans-family :foreground "gray35" :slant italic
       :height 1.0))
  "Face of the password page's line saying what its keys do."
  :group 'lispm-auth)

(defface lispm-auth-page-footer
  `((t :family ,lispm-auth--sans-family :foreground "gray45" :height 0.95))
  "Face of the password page's line of keys at its foot."
  :group 'lispm-auth)

;;;; Pluggable UI hooks

(defvar lispm-auth--page-event-function #'read-event
  "Function returning the next event on the password page.
Tests replace it.")

(defvar lispm-auth--page-show-function #'lispm-auth--page-show
  "Function showing the password page.  Tests replace it.")

(defvar lispm-auth--page-hide-function #'lispm-auth--page-hide
  "Function hiding the password page.  Tests replace it.")

(defvar lispm-auth-page-window-draw-function nil
  "Function drawing a password page as a window.
It is called with PAGE on a graphical display, instead of the built-in
drawing, for windowed pages: those that set a password, and every page
when `lispm-auth-page-windowed' is non-nil.  PAGE's buffer is current
and empty, and its frame is shown; the function fills it and returns.
Nil draws every page the built-in way.")

(defvar lispm-auth-page-window-event-function nil
  "Translate a windowed password PAGE's mouse EVENT into an action.
Called with PAGE and EVENT for a primary-button click when windowed
drawing is in use.  Return `confirm', `cancel', or nil.")

(define-derived-mode lispm-auth-page-mode special-mode "LispM Password"
  "Major mode of the page asking for LispM's password.
The page reads keys as events, see `lispm-auth-page-read'."
  (setq-local truncate-lines t
              mode-line-format nil
              header-line-format nil
              tab-line-format nil
              left-fringe-width 0
              right-fringe-width 0
              left-margin-width 0
              right-margin-width 0
              fringe-indicator-alist nil
              auto-hscroll-mode nil
              hscroll-margin 0
              cursor-type nil
              display-line-numbers nil
              buffer-read-only t))

;;;; Page content & layout

(defun lispm-auth--page-title (&optional page)
  "Return the title PAGE shows for itself.
A page asking for a new password says so; one asking for the password
the store has names LispM, or the application it is opening."
  (pcase (plist-get page :stage)
    ((or 'new 'again) (lispm-auth-translate "Set a Password"))
    (_ (lispm-auth--page-app-name))))

(defun lispm-auth--page-bullet ()
  "Return the character a typed password shows as."
  (if (and (display-graphic-p) (char-displayable-p ?•)) "•" "*"))

(defun lispm-auth-page-logo-file ()
  "Return the file of the password page's logo, or nil when there is none."
  (seq-find
   (lambda (file) (and (stringp file) (file-readable-p file)))
   (list lispm-auth-page-logo
         (when lispm-auth--package-directory
           (expand-file-name "images/lispm-lambda.png"
                             lispm-auth--package-directory))
         (when-let* ((library (locate-library "lispm-auth")))
           (expand-file-name "images/lispm-lambda.png"
                             (file-name-directory library)))
         (when load-file-name
           (expand-file-name "images/lispm-lambda.png"
                             (file-name-directory load-file-name)))
         (when (fboundp 'lispm-ui-icon-file)
           (condition-case nil
               (lispm-ui-icon-file 'lambda)
             (error nil))))))

(defalias 'lispm-auth--page-logo-file #'lispm-auth-page-logo-file)

(defvar lispm-auth--page-logo-image nil
  "The logo image object the password page shows, once made.")
(defvar lispm-auth--page-logo-image-file nil
  "The file `lispm-auth--page-logo-image' was made from.")

(defun lispm-auth--page-logo-image ()
  "Return the password page's logo as an image, or nil when there is none."
  (let ((file (lispm-auth-page-logo-file)))
    (when file
      (unless (and lispm-auth--page-logo-image
                   (equal file lispm-auth--page-logo-image-file))
        (setq lispm-auth--page-logo-image
              (condition-case nil
                  (create-image file 'png nil
                                :width lispm-auth-page-logo-size
                                :height lispm-auth-page-logo-size
                                :ascent 'center)
                (error nil))
              lispm-auth--page-logo-image-file file))
      lispm-auth--page-logo-image)))

(defun lispm-auth--page-field (password)
  "Return PASSWORD as the terminal page's masked field.
A terminal draws no face box, so the field is brackets around
underscores, which every terminal shows."
  (let* ((bullet (lispm-auth--page-bullet))
         (width lispm-auth-page-field-width)
         (masked (mapconcat (lambda (_character) bullet) password "")))
    (concat (propertize "[" 'face 'lispm-auth-page-field)
            (propertize (concat masked
                                (make-string (max 1 (- width (length masked)))
                                             ?_))
                        'face 'lispm-auth-page-field)
            (propertize "]" 'face 'lispm-auth-page-field))))

(defun lispm-auth--page-placeholder (page)
  "Return the word PAGE's empty field shows, before a key is typed."
  (pcase (plist-get page :stage)
    ('current (lispm-auth-translate "Current password"))
    ('new (lispm-auth-translate "New password"))
    ('again (lispm-auth-translate "Enter it again"))
    (_ (lispm-auth-translate "LispM password"))))

(defun lispm-auth--page-field-image (page)
  "Return PAGE's field as an image: a white box with what is typed in it.
Drawing it as an image keeps it the size a field has, beside a logo
many times its height, in one line."
  (let* ((password (or (plist-get page :password) ""))
         (empty (string-empty-p password))
         (bullet (lispm-auth--page-bullet))
         (masked (mapconcat (lambda (_character) bullet) password ""))
         (masked (if (> (length masked) 26) (substring masked -26) masked))
         (shown (if empty (lispm-auth--page-placeholder page) masked))
         (width lispm-auth-page-field-pixels)
         (height lispm-auth-page-field-height)
         (svg (format (concat "<svg xmlns=\"http://www.w3.org/2000/svg\""
                              " width=\"%d\" height=\"%d\">"
                              "<rect x=\"0.5\" y=\"0.5\" width=\"%d\" height=\"%d\""
                              " rx=\"7\" fill=\"#FFFFFF\" stroke=\"#8A8A8A\"/>"
                              "<text x=\"20\" y=\"%d\""
                              " font-family=\"%s, Helvetica, Arial, sans-serif\""
                              " font-size=\"20\" letter-spacing=\"%d\""
                              " fill=\"%s\" font-style=\"%s\">%s</text></svg>")
                      width height (- width 1) (- height 1)
                      (+ (/ height 2) 7)
                      (lispm-auth--sans-serif-family)
                      (if empty 0 3)
                      (if empty "#8A8A8A" "#111111")
                      (if empty "italic" "normal")
                      shown)))
    (create-image svg 'svg t :ascent 'center)))

(defun lispm-auth--page-divider-image ()
  "Return the upright rule between the page's logo and its field."
  (create-image (concat "<svg xmlns=\"http://www.w3.org/2000/svg\""
                        " width=\"2\" height=\"88\">"
                        "<rect width=\"2\" height=\"88\" rx=\"1\""
                        " fill=\"#A0A0A0\"/></svg>")
                'svg t :ascent 'center))

(defun lispm-auth--page-stretch-to (x)
  "Return a stretch space that puts the next character at X pixels."
  (propertize " " 'display
              (list 'space :align-to (list (round x)))))

(defun lispm-auth--page-text-width (page)
  "Return the width in pixels of the text area PAGE is drawn in."
  (let ((window (and (plist-get page :buffer)
                     (get-buffer-window (plist-get page :buffer) t))))
    (if window
        (window-body-width window t)
      (frame-pixel-width (plist-get page :frame)))))

(defun lispm-auth--page-row (page)
  "Return the line showing PAGE's logo, an upright rule, and its field.
The three are placed at absolute pixels, so that the logo can move to
the page's centre when PAGE's password is answered: `:slide' is how far
along that way it is, from 0 to 1."
  (let* ((window-width (lispm-auth--page-text-width page))
         (logo (lispm-auth--page-logo-image))
         (field (lispm-auth--page-field-image page))
         (divider (and logo (lispm-auth--page-divider-image)))
         (gap 24)
         (logo-width (if logo lispm-auth-page-logo-size 0))
         (divider-width (if logo 2 0))
         (field-width lispm-auth-page-field-pixels)
         (total (+ (if logo (+ logo-width gap divider-width gap) 0)
                   field-width))
         (left (max 0 (round (- window-width total) 2)))
         (divider-x (+ left logo-width (if logo gap 0)))
         (field-x (if logo (+ divider-x divider-width gap) left))
         (slide (plist-get page :slide))
         (centre-x (max 0 (round (- window-width logo-width) 2)))
         (logo-x (if (and slide logo)
                     (round (+ left (* slide (- centre-x left))))
                   left)))
    (propertize
     (concat
      (when logo
        (concat (lispm-auth--page-stretch-to logo-x)
                (propertize " " 'display logo 'lispm-auth-page-logo logo)))
      (unless slide
        (concat (when divider
                  (concat (lispm-auth--page-stretch-to divider-x)
                          (propertize " " 'display divider)))
                (lispm-auth--page-stretch-to field-x)
                (propertize " " 'display field
                            'lispm-auth-page-field-image field))))
     'lispm-auth-page-row t)))

(defun lispm-auth--page-prompt (page)
  "Return the prompt PAGE asks its password with, without trailing blanks."
  (let ((prompt (string-trim-right
                 (if (eq (plist-get page :stage) 'again)
                     "Enter the new password again:"
                   (or (plist-get page :prompt) "LispM password:")))))
    (if (member prompt '("Enter the new password again:"
                         "LispM password:"
                         "New LispM password:"))
        (lispm-auth-translate prompt)
      prompt)))

(defun lispm-auth--page-answer (page)
  "Return the line under PAGE's field: its message, or what Return does."
  (if-let* ((message (plist-get page :message)))
      (propertize message 'face 'lispm-auth-page-error)
    (propertize (pcase (plist-get page :stage)
                  ('new (lispm-auth-translate "Choose a password for %s's secrets.  It is asked for at each start."
                                              (lispm-auth--page-app-name)))
                  ('again (lispm-auth-translate "It is asked for at each start."))
                  ('current (lispm-auth-translate "Return verifies the current password."))
                  (_ (lispm-auth-translate "Return opens the store.")))
                'face 'lispm-auth-page-hint)))

(defun lispm-auth--page-footer-items (page)
  "Return the key-hint strings PAGE shows at its foot."
  (delq nil
        (list (lispm-auth-translate "Return confirms")
              (lispm-auth-translate "Esc cancels")
              (and (plist-get page :change)
                   (lispm-auth-translate "C-p changes the password"))
              (and (lispm-auth--page-resettable-p page)
                   (lispm-auth-translate "C-r resets the store")))))

(defun lispm-auth--page-footer (page)
  "Return the line of keys PAGE answers to, at its foot."
  (let* ((items (lispm-auth--page-footer-items page))
         (separator (if (and (not (display-graphic-p)) (> (length items) 2))
                        "  "
                      "      ")))
    (string-join items separator)))

(defun lispm-auth--page-lines (page)
  "Return the lines PAGE shows, in order, each with the face it has.
A graphical display gets a composition with the logo and generous
spacing; a terminal, where a face's height is not drawn, the compact
one."
  (let* ((password (or (plist-get page :password) ""))
         (title (lispm-auth--page-title page))
         (prompt (lispm-auth--page-prompt page))
         (answer (lispm-auth--page-answer page))
         (footer (lispm-auth--page-footer page)))
    (if (display-graphic-p)
        (list (propertize title 'face 'lispm-auth-page-title)
              (propertize (lispm-auth-translate "Encrypted Secrets")
                          'face 'lispm-auth-page-tagline)
              ""
              (lispm-auth--page-row page)
              ""
              answer
              ""
              (propertize footer 'face 'lispm-auth-page-footer))
      (let ((rule (make-string (max 12 (- lispm-auth-page-width 8)) ?─)))
        (list (propertize title 'face 'lispm-auth-page-title)
              (propertize rule 'face 'lispm-auth-page-rule)
              (propertize (lispm-auth-translate "Encrypted Secrets")
                          'face 'lispm-auth-page-hint)
              ""
              prompt
              ""
              (lispm-auth--page-field password)
              ""
              answer
              ""
              (propertize footer 'face 'lispm-auth-page-hint))))))

(defun lispm-auth--page-group-width (lines)
  "Return the number of columns LINES take up, the widest of them."
  (apply #'max (mapcar #'string-width lines)))

(defun lispm-auth--page-text-margins ()
  "Return (LEFT TOP), in character cells, around the page on a terminal."
  (list 3 1))

(defun lispm-auth--page-line-pixels (line frame)
  "Return the height LINE takes in FRAME, in pixels."
  (cond ((get-text-property 0 'lispm-auth-page-row line)
         (max (frame-char-height frame) lispm-auth-page-logo-size))
        ((string-empty-p line) (frame-char-height frame))
        (t (let* ((face (get-text-property 0 'face line))
                  (height (and (facep face)
                               (framep frame)
                               (frame-live-p frame)
                               (face-attribute face :height frame nil))))
             (ceiling (* (frame-char-height frame)
                         (if (numberp height) height 1)))))))

(defun lispm-auth--page-text-height (page)
  "Return the height in pixels of the text area PAGE is drawn in."
  (let ((window (and (plist-get page :buffer)
                     (get-buffer-window (plist-get page :buffer) t))))
    (if window
        (window-body-height window t)
      (frame-pixel-height (plist-get page :frame)))))

(defun lispm-auth--page-top-lines (lines page)
  "Return how many blank lines go above LINES to centre them on PAGE.
The block sits a little above the middle, as a title page does."
  (let* ((frame (plist-get page :frame))
         (content (seq-reduce (lambda (total line)
                                (+ total (lispm-auth--page-line-pixels
                                          line frame)))
                              lines 0))
         (room (max 0 (- (lispm-auth--page-text-height page) content)))
         (top (* 0.44 room)))
    (max 0 (round top (max 1 (frame-char-height frame))))))

(defun lispm-auth--page-prefix (line)
  "Return a stretch space that centres LINE on the page's frame.
The space is an `:align-to' display specification, so faces whose font
is larger than the frame's own still centre on the screen's middle."
  (let ((logo (get-text-property 0 'lispm-auth-page-logo line)))
    (propertize " " 'display
                (if logo
                    (list 'space :align-to
                          (list '- 'center (cons 0.5 logo)))
                  (list 'space :align-to
                        (list '- 'center
                              (cons 0.5 (list (max 1 (string-pixel-width
                                                      line))))))))))

;;;; Page display, redraw & event loop

(defun lispm-auth--page-windowed-p (page)
  "Return non-nil when PAGE is drawn as a window.
The pages that set a password are windows, and so is the whole flow that
changes one; so is every page when `lispm-auth-page-windowed' is non-nil."
  (and (display-graphic-p)
       (or lispm-auth-page-window-draw-function
           (fboundp 'lispm-auth--window-page-draw))
       (or lispm-auth-page-windowed
           lispm-auth--changing
           (memq (plist-get page :stage) '(new again)))))

(defalias 'lispm-auth-page-windowed-p #'lispm-auth--page-windowed-p)

(defun lispm-auth--page-redraw (page)
  "Draw PAGE in its buffer as it stands now."
  (lispm-auth--hide-page-cursor page)
  (let ((buffer (plist-get page :buffer)))
    (when (buffer-live-p buffer)
      (let* ((frame (plist-get page :frame))
             (graphic (and (display-graphic-p) (frame-live-p frame))))
        (with-current-buffer buffer
          (let ((inhibit-read-only t))
            (erase-buffer)
            (cond
             ((lispm-auth--page-windowed-p page)
              (funcall (or lispm-auth-page-window-draw-function
                           #'lispm-auth--window-page-draw)
                       page))
             (graphic
              (let ((lines (lispm-auth--page-lines page)))
                (insert (make-string (lispm-auth--page-top-lines lines page)
                                     ?\n))
                (dolist (line lines)
                  (unless (or (string-empty-p line)
                              (get-text-property 0 'lispm-auth-page-row line))
                    (insert (lispm-auth--page-prefix line)))
                  (insert line "\n"))))
             (t
              (let ((lines (lispm-auth--page-lines page))
                    (margins (lispm-auth--page-text-margins)))
                (insert (make-string (nth 1 margins) ?\n))
                (dolist (line lines)
                  (insert (make-string (nth 0 margins) ?\s) line "\n")))))
            (goto-char (point-min)))))))
  (when (and (not noninteractive) (buffer-live-p (plist-get page :buffer)))
    (force-mode-line-update t)
    (sit-for 0)))

(defalias 'lispm-auth-page-redraw #'lispm-auth--page-redraw)

(defun lispm-auth--page-fill-frame (frame buffer &optional zero-margins)
  "Display BUFFER in the sole non-minibuffer window on FRAME.
When ZERO-MARGINS is non-nil, zero the selected window's fringes and margins."
  (when (and (window-live-p (selected-window))
             (or (window-minibuffer-p (selected-window))
                 (window-dedicated-p (selected-window))
                 (window-parameter (selected-window) 'window-side)))
    (when-let* ((main (or (and (framep frame)
                               (seq-find (lambda (w)
                                           (not (window-parameter w 'window-side)))
                                         (window-list frame 'no-mini)))
                          (window-main-window frame)
                          (frame-first-window frame))))
      (when (window-live-p main)
        (select-window main))))
  (when (and (framep frame) (frame-live-p frame) (fboundp 'walk-window-subtree))
    (walk-window-subtree
     (lambda (w) (set-window-parameter w 'window-atom nil))
     (frame-root-window frame) t))
  (let ((ignore-window-parameters t))
    (delete-other-windows))
  (let ((window (selected-window)))
    (when (window-live-p window)
      (set-window-dedicated-p window nil)
      (when zero-margins
        (set-window-fringes window 0 0)
        (set-window-margins window 0 0))
      (dolist (p '(window-side window-slot window-atom
                   no-other-window no-delete-other-windows))
        (set-window-parameter window p nil))
      (set-window-buffer window buffer)))
  (let ((switch-to-buffer-obey-display-actions nil))
    (switch-to-buffer buffer))
  (when (and (framep frame)
             (> (length (window-list frame 'no-mini)) 1))
    (when-let* ((win (get-buffer-window buffer frame)))
      (select-window win 'norecord))
    (let ((ignore-window-parameters t))
      (delete-other-windows (selected-window))))
  (redisplay t))

(defun lispm-auth--frame-effectively-visible-p (frame)
  "Return non-nil when FRAME and every ancestor frame are visibly shown."
  (when (and (framep frame) (frame-live-p frame))
    (let ((current frame)
          (seen nil)
          (visible t))
      (while (and visible current (not (memq current seen)))
        (push current seen)
        (if (and (frame-live-p current)
                 (eq (frame-visible-p current) t))
            (setq current (frame-parent current))
          (setq visible nil)))
      visible)))

(defun lispm-auth--root-frame (frame)
  "Return the top-level root ancestor frame of FRAME."
  (let ((current frame)
        (seen (list frame))
        (parent (and (framep frame) (frame-live-p frame) (frame-parent frame))))
    (while (and parent (frame-live-p parent) (not (memq parent seen)))
      (push parent seen)
      (setq current parent
            parent (frame-parent parent)))
    current))

(defun lispm-auth--page-hide-descendants (page frame)
  "Hide visible descendant frames of FRAME and record them on PAGE."
  (when (and (framep frame) (frame-live-p frame))
    (let ((descendants (lispm-auth--visible-descendant-frames frame)))
      (when descendants
        (plist-put page :hidden-descendants descendants)
        (dolist (child (reverse descendants))
          (lispm-auth--safe-frame-visibility child nil))))))

(defun lispm-auth--page-show (page)
  "Show PAGE, where the page that asks for a password belongs.
Windowed pages keep the frame's size and place; full-screen pages hide
chrome bars while open and restore them on close."
  (plist-put page :caller-buffer (current-buffer))
  (let ((buffer (get-buffer-create " *LispM Password*")))
    (with-current-buffer buffer
      (lispm-auth-page-mode)
      (when (fboundp 'display-line-numbers-mode)
        (display-line-numbers-mode -1)))
    (setf (plist-get page :buffer) buffer)
    (when (not noninteractive)
      (let ((frame (selected-frame)))
        (cond
         ((lispm-auth--page-windowed-p page)
          (when (and (framep frame)
                     (frame-live-p frame)
                     (not (lispm-auth--frame-effectively-visible-p frame)))
            (let ((root (lispm-auth--root-frame frame)))
              (unless (eq root frame)
                (plist-put page :caller-frame frame)
                (select-frame root)
                (setq frame root))))
          (let* ((real-frame-p (and (framep frame) (frame-live-p frame)))
                 (vis (frame-visible-p frame)))
            (plist-put page :fringe-background
                       (and real-frame-p (face-attribute 'fringe :background frame)))
            (setf (plist-get page :frame) frame
                  (plist-get page :window-configuration)
                  (current-window-configuration frame)
                  (plist-get page :frame-parameters)
                  (append
                   (mapcar (lambda (parameter)
                             (cons parameter (frame-parameter frame parameter)))
                           '(background-color foreground-color))
                   (unless (eq vis t)
                     (lispm-auth--page-hide-descendants page frame)
                     (if (eq vis 'icon)
                         (make-frame-visible frame)
                       (set-frame-parameter frame 'visibility t))
                     (list (cons 'visibility vis))))))
          (lispm-auth--page-fill-frame frame buffer))
         (t
          (when (and (framep frame)
                     (frame-live-p frame)
                     (not (lispm-auth--frame-effectively-visible-p frame)))
            (let* ((screen (lispm-auth--screen-frame))
                   (target (if (lispm-auth--frame-effectively-visible-p screen)
                               screen
                             (lispm-auth--root-frame frame))))
              (unless (eq target frame)
                (plist-put page :caller-frame frame)
                (select-frame target)
                (setq frame target))))
          (let* ((real-frame-p (and (framep frame) (frame-live-p frame)))
                 (vis (if real-frame-p (frame-visible-p frame) t))
                 (needs-reveal (and real-frame-p
                                    (not (lispm-auth--frame-effectively-visible-p frame)))))
            (plist-put page :fringe-background
                       (and real-frame-p (face-attribute 'fringe :background frame)))
            (setf (plist-get page :frame) frame
                  (plist-get page :window-configuration)
                  (current-window-configuration)
                  (plist-get page :frame-parameters)
                  (append
                   (mapcar (lambda (parameter)
                             (cons parameter (frame-parameter frame parameter)))
                           '(menu-bar-lines tool-bar-lines tab-bar-lines))
                   (when (and needs-reveal (not (eq vis t)))
                     (list (cons 'visibility vis)))))
            (when (frame-live-p frame)
              (when needs-reveal
                (lispm-auth--page-hide-descendants page frame)
                (make-frame-visible frame))
              (dolist (parameter '(menu-bar-lines tool-bar-lines tab-bar-lines))
                (set-frame-parameter frame parameter 0))))
          (lispm-auth--page-fill-frame frame buffer t)))))
    (lispm-auth--page-redraw page)))

(defalias 'lispm-auth-page-show #'lispm-auth--page-show)

(defun lispm-auth--page-hide (page)
  "Hide PAGE, forget its password, and put the windows back as they were."
  (let ((buffer (plist-get page :buffer))
        (configuration (plist-get page :window-configuration))
        (frame (plist-get page :frame))
        (caller-frame (plist-get page :caller-frame))
        (caller-buffer (plist-get page :caller-buffer))
        (hidden-descendants (plist-get page :hidden-descendants))
        (fringe-bg (plist-get page :fringe-background))
        (parameters (plist-get page :frame-parameters)))
    (unwind-protect
        (progn
          (when (frame-live-p frame)
            (when (and fringe-bg (framep frame))
              (condition-case nil
                  (set-face-attribute 'fringe frame :background fringe-bg)
                (error nil)))
            (dolist (parameter parameters)
              (condition-case nil
                  (if (and (eq (car parameter) 'visibility)
                           (eq (cdr parameter) 'icon))
                      (iconify-frame frame)
                    (set-frame-parameter frame (car parameter) (cdr parameter)))
                (error nil))))
          (when (window-configuration-p configuration)
            (condition-case nil
                (set-window-configuration configuration)
              (error nil)))
          (when (buffer-live-p buffer)
            (kill-buffer buffer)))
      (dolist (child hidden-descendants)
        (when (and (framep child) (frame-live-p child))
          (condition-case nil
              (lispm-auth--safe-frame-visibility child t)
            (error nil))))
      (when (and caller-frame
                 (frame-live-p caller-frame)
                 (not (eq caller-frame (selected-frame))))
        (condition-case nil
            (select-frame caller-frame)
          (error nil)))
      (when (and caller-buffer (buffer-live-p caller-buffer))
        (set-buffer caller-buffer))
      (dolist (key '(:password :first))
        (let ((value (plist-get page key)))
          ;; `:result' is the very string `lispm-auth--page-read' returns,
          ;; and the store is encrypted with it once the page is gone:
          ;; clearing it here would answer with NUL characters.
          (when (and (stringp value) (> (length value) 0)
                     (not (eq value (plist-get page :result))))
            (lispm-auth--clear-string value))))
      (setf (plist-get page :password) ""
            (plist-get page :first) nil
            (plist-get page :frame) nil
            (plist-get page :frame-parameters) nil
            (plist-get page :window-configuration) nil)
      (when (plist-member page :caller-frame)
        (plist-put page :caller-frame nil))
      (when (plist-member page :caller-buffer)
        (plist-put page :caller-buffer nil))
      (when (plist-member page :hidden-descendants)
        (plist-put page :hidden-descendants nil))
      (when (plist-member page :fringe-background)
        (plist-put page :fringe-background nil)))))

(defalias 'lispm-auth-page-hide #'lispm-auth--page-hide)

(defun lispm-auth--page-add (page character)
  "Add CHARACTER to PAGE's password, and draw it masked."
  (setf (plist-get page :password)
        (concat (or (plist-get page :password) "") (char-to-string character))
        (plist-get page :message) nil)
  (lispm-auth--page-redraw page))

(defun lispm-auth--page-backspace (page)
  "Take the last character off PAGE's password."
  (let ((password (or (plist-get page :password) "")))
    (unless (string-empty-p password)
      (setf (plist-get page :password) (substring password 0 -1)
            (plist-get page :message) nil)
      (lispm-auth--page-redraw page))))

(defun lispm-auth--page-slide (page)
  "Slide PAGE's logo to its field's place, as a password is answered.
The page then closes, and what the password opened comes up in its
stead.  Nothing is drawn where a display cannot show the logo."
  (when (and (not noninteractive)
             (display-graphic-p)
             (not (lispm-auth--page-windowed-p page))
             (frame-live-p (plist-get page :frame))
             (lispm-auth--page-logo-image))
    (let ((steps 14))
      (dotimes (step (1+ steps))
        (setf (plist-get page :slide) (/ step (float steps)))
        (lispm-auth--page-redraw page)
        (sit-for 0.02))
      (setf (plist-get page :slide) nil))))

(defun lispm-auth--page-submit (page)
  "Answer PAGE as Return does: the password, or the second entry of a new one."
  (let ((password (or (plist-get page :password) ""))
        (stage (plist-get page :stage)))
    (cond
     ((string-empty-p password)
      (setf (plist-get page :message)
            (if (plist-get page :confirm)
                (lispm-auth-translate "Choose a password for LispM's secrets.")
              (lispm-auth-translate "Type the password.")))
      (lispm-auth--page-redraw page))
     ((memq stage '(single current))
      (setf (plist-get page :result) password)
      (lispm-auth--page-slide page)
      (setf (plist-get page :done) t))
     ((eq stage 'new)
      (setf (plist-get page :first) password
            (plist-get page :password) ""
            (plist-get page :stage) 'again
            (plist-get page :message) nil)
      (lispm-auth--page-redraw page))
     ((eq stage 'again)
      (if (equal password (plist-get page :first))
          (progn
            (setf (plist-get page :result) password)
            (lispm-auth--page-slide page)
            (setf (plist-get page :done) t))
        (setf (plist-get page :message)
              (lispm-auth-translate "The passwords do not match.  Try again.")
              (plist-get page :first) nil
              (plist-get page :password) ""
              (plist-get page :stage) 'new)
        (lispm-auth--page-redraw page))))))

(defun lispm-auth--page-handle (page event)
  "Answer PAGE's EVENT: a character, keyboard action, or window click."
  (let ((event-fn (or lispm-auth-page-window-event-function
                      #'lispm-auth--window-page-event)))
    (when (and (consp event)
               (memq (car event) '(mouse-1 drag-mouse-1 double-mouse-1 triple-mouse-1))
               event-fn
               (lispm-auth--page-windowed-p page))
      (setq event (funcall event-fn page event))))
  (cond
   ((or (eq event 'confirm) (eq event 'return) (eq event 'kp-enter)
        (eql event ?\r) (eql event ?\n))
    (lispm-auth--page-submit page))
   ((or (eq event 'escape) (eq event 'cancel)
        (eql event ?\C-g) (eql event 27))
    (setf (plist-get page :result) nil
          (plist-get page :done) t))
   ((and (or (eq event 'change) (eql event ?\C-p))
         (plist-get page :change))
    (setf (plist-get page :result) 'change
          (plist-get page :done) t))
   ((and (or (eq event 'reset) (eql event ?\C-r))
         (lispm-auth--page-resettable-p page))
    (setf (plist-get page :result) 'reset
          (plist-get page :done) t))
   ((or (eq event 'backspace) (eq event 'delete)
        (eql event ?\d) (eql event ?\C-h))
    (lispm-auth--page-backspace page))
   ((and (integerp event) (>= event 32) (/= event 127))
    (lispm-auth--page-add page event))))

(defun lispm-auth--page-read-1 (prompt confirm message)
  "Show the password page on the selected frame and read a password.
PROMPT is the field prompt, CONFIRM non-nil asks twice, MESSAGE is shown below."
  (let ((echo-keystrokes 0)
        (page (list :prompt prompt
                    :confirm (and confirm t)
                    :message message
                    :operation (cond (lispm-auth--changing 'change)
                                     (confirm 'setup)
                                     (t 'unlock))
                    :stage (cond (confirm 'new)
                                 (lispm-auth--changing 'current)
                                 (t 'single))
                    :change (and (not confirm)
                                 (not lispm-auth--changing)
                                 (lispm-auth-store-exists-p))
                    :reset (and (not confirm)
                                (not lispm-auth--changing)
                                (lispm-auth-store-exists-p))
                    :password ""
                    :first nil
                    :result nil
                    :done nil
                    :buffer nil
                    :frame nil
                    :caller-frame nil
                    :caller-buffer nil
                    :hidden-descendants nil
                    :fringe-background nil
                    :frame-parameters nil
                    :slide nil
                    :window-configuration nil)))
    (unwind-protect
        (progn
          (lispm-auth--page-clear-echo)
          (funcall lispm-auth--page-show-function page)
          (while (not (plist-get page :done))
            (condition-case nil
                (let ((event (funcall lispm-auth--page-event-function)))
                  (lispm-auth--page-clear-echo)
                  (lispm-auth--page-handle page event))
              (quit (setf (plist-get page :result) nil
                          (plist-get page :done) t))))
          (plist-get page :result))
      (lispm-auth--page-clear-echo)
      (funcall lispm-auth--page-hide-function page))))

(defun lispm-auth--page-read (prompt confirm message)
  "Ask for a password on the page, at PROMPT, twice when CONFIRM is non-nil.
MESSAGE is shown under the field, as why it is asked again.  Return the
password, or nil when Escape was pressed."
  (if (and (not noninteractive)
           (display-graphic-p)
           (not lispm-auth-force-fullscreen)
           (not (lispm-auth--terminal-mode-p))
           (eq lispm-auth--page-show-function #'lispm-auth--page-show)
           (not (lispm-auth--dialog-frame-p (selected-frame)))
           (or lispm-auth-page-windowed
               (lispm-auth-started-hidden-p)
               (lispm-auth--windowed-frame-p (selected-frame))))
      (let ((lispm-auth-page-windowed t))
        (lispm-auth--call-in-window
         (lambda ()
           (lispm-auth--page-read-1 prompt confirm message))))
    (lispm-auth--page-read-1 prompt confirm message)))

(defalias 'lispm-auth-page-read #'lispm-auth--page-read)

(defun lispm-auth--read-password (prompt &optional confirm)
  "Ask for a password at PROMPT on the password page.
With CONFIRM non-nil, ask for it twice.  Return nil in a batch Emacs,
which cannot ask."
  (if noninteractive
      (progn
        (message "LispM Auth: a password is needed, and this Emacs cannot ask for one")
        nil)
    (lispm-auth--page-read prompt confirm lispm-auth-password-message)))

(defalias 'lispm-auth-read-password #'lispm-auth--read-password)

(unless (featurep 'lispm-auth-ui)
  (when (eq lispm-auth-password-function #'lispm-auth--default-password-reader)
    (setq lispm-auth-password-function #'lispm-auth--read-password)))

(provide 'lispm-auth-ui)
;;; lispm-auth-ui.el ends here

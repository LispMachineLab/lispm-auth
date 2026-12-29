;;; lispm-auth-window.el --- Windowed dialog and frame management for LispM Auth -*- lexical-binding: t; -*-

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

;; Optional Platinum-styled windowed SVG password dialog, standalone
;; dialog frame management, and windowed/full-screen unlock helpers.
;; Integrates with host environments exclusively through documented
;; `lispm-auth-*' hooks and predicates; never calls desktop internals.

;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'subr-x)
(require 'svg)
(require 'lispm-auth-core)

;; Optional public `lispm-ui' rendering helpers (graceful fallback when absent).
(declare-function lispm-ui-palette-update "lispm-ui-palette" ())
(declare-function lispm-ui-grey "lispm-ui-palette" (palette level))
(declare-function lispm-ui-svg-fill "lispm-ui-draw" (svg x y width height color))
(declare-function lispm-ui-svg-row "lispm-ui-draw" (svg from to y color))
(declare-function lispm-ui-svg-column "lispm-ui-draw" (svg x from to color))
(declare-function lispm-ui-svg-embed "lispm-ui-draw" (svg child x y width height))
(declare-function lispm-ui-svg-content "lispm-ui-draw" (svg content x y height color &optional default-face))
(declare-function lispm-ui-svg-push-button "lispm-ui-controls" (svg x y palette label width &rest args))
(declare-function lispm-ui-push-button-width "lispm-ui-controls" (label))
(declare-function lispm-ui-title-layout "lispm-ui-window" (width title-width &optional controls margins))
(declare-function lispm-ui-draw-title-part "lispm-ui-window" (palette width &rest args))
(declare-function lispm-ui-text-width "lispm-ui-text" (string &optional face))
(declare-function lispm-ui-alert-wrap "lispm-ui-alert" (text width &optional face))
(declare-function lispm-ui-popup-set-size "lispm-ui-popup" (frame width height))
(defvar lispm-ui-current-palette)
(defvar lispm-ui-title-bar-height)
(defvar lispm-ui-button-height)

(defvar evil-emacs-state-cursor)
(defvar evil-normal-state-cursor)
(defvar evil-insert-state-cursor)
(defvar evil-motion-state-cursor)
(defvar lispm-auth--page-show-function)
(declare-function lispm-auth--page-show "lispm-auth-ui" (page))

;;;; Shared UI primitives

(defun lispm-auth--sans-serif-family ()
  "Return the preferred sans-serif font family for this operating system."
  (pcase system-type
    ('windows-nt "Segoe UI")
    ('darwin "Helvetica Neue")
    (_ "Sans")))

(defconst lispm-auth--sans-family (lispm-auth--sans-serif-family)
  "Preferred sans-serif font family for this operating system.")

(defun lispm-auth--page-app-name ()
  "Return the name of the application the password is asked for."
  (let ((app (car lispm-auth--starting-apps)))
    (cond ((null app) "LispM")
          ((memq app '(lispm desktop)) "LispM")
          (t (capitalize (symbol-name app))))))

(defun lispm-auth--page-resettable-p (page)
  "Return non-nil when PAGE offers `C-r' to reset the store."
  (if (plist-member page :reset)
      (and (plist-get page :reset) t)
    (and (plist-get page :change) t)))

(defun lispm-auth--page-clear-echo ()
  "Clear echoed keys and any minibuffer message while reading a password."
  (clear-this-command-keys)
  (when (and (not noninteractive) (current-message))
    (let ((message-log-max nil))
      (message nil))))

(defun lispm-auth--dialog-frame-p (frame)
  "Return non-nil when FRAME is already an Auth dialog frame."
  (and (framep frame)
       (or (frame-parameter frame 'lispm-auth-dialog)
           (and (functionp lispm-auth-dialog-frame-predicate)
                (funcall lispm-auth-dialog-frame-predicate frame)))))

(defun lispm-auth--windowed-frame-p (frame)
  "Return non-nil when FRAME requires opening a standalone windowed dialog."
  (and (framep frame)
       (functionp lispm-auth-windowed-frame-predicate)
       (funcall lispm-auth-windowed-frame-predicate frame)))

(defun lispm-auth--safe-frame-visibility (frame visible)
  "Set live FRAME visibility to VISIBLE, ignoring sole-frame display errors."
  (when (frame-live-p frame)
    (condition-case nil
        (if visible
            (make-frame-visible frame)
          (make-frame-invisible frame t))
      (error nil))))

(defun lispm-auth--hide-page-cursor (&optional page)
  "Hide the cursor in PAGE's buffer and window, running window sync hooks."
  (let ((buf (or (and page (plist-get page :buffer))
                 (get-buffer " *LispM Password*"))))
    (when (buffer-live-p buf)
      (with-current-buffer buf
        (setq-local cursor-type nil
                    cursor-in-non-selected-windows nil
                    evil-emacs-state-cursor '(nil)
                    evil-normal-state-cursor '(nil)
                    evil-insert-state-cursor '(nil)
                    evil-motion-state-cursor '(nil)))
      (when-let* ((win (get-buffer-window buf t))
                  ((window-live-p win)))
        (internal-show-cursor win nil)
        (run-hook-with-args 'lispm-auth-window-sync-functions win)
        (set-window-scroll-bars win 0 nil 0 nil)))))

;;;; Windowed unlock SVG dialog

(defconst lispm-auth-window-width 520
  "Width in pixels of the windowed password dialog.")

(defconst lispm-auth-window-height 240
  "Height in pixels of the windowed password dialog.")

(defconst lispm-auth--window-margin 20
  "Pixels left clear between the password window's sides and its contents.")

(defconst lispm-auth--window-frame-inset '(6 . 1)
  "Where a window's content stands inside its Platinum frame: (LEFT . TOP).")

(defun lispm-auth--window-frame-margins ()
  "Return (LEFT TOP RIGHT BOTTOM) pixels around the Platinum window frame."
  (pcase-let ((`(,side . ,top) lispm-auth--window-frame-inset))
    (list side top (1+ side) (1+ side))))

(defun lispm-auth--window-palette ()
  "Return the palette the password window is drawn in."
  (or (bound-and-true-p lispm-ui-current-palette)
      (and (fboundp 'lispm-ui-palette-update)
           (condition-case nil
               (lispm-ui-palette-update)
             (error nil)))
      '(:desktop "#6E6E6E" :content "#FFFFFF" :chrome "#DDDDDD"
        :light "#FFFFFF" :text "#000000" :muted "#777777"
        :outline "#000000" :alert-dark "#CE3131")))

(defun lispm-auth--window-grey (palette level)
  "Return grey LEVEL (0..255) in PALETTE."
  (if (fboundp 'lispm-ui-grey)
      (lispm-ui-grey palette level)
    (format "#%02X%02X%02X" level level level)))

(defun lispm-auth--svg-fill (svg x y width height color)
  "Fill a rectangle on SVG at X, Y, WIDTH by HEIGHT in COLOR."
  (if (fboundp 'lispm-ui-svg-fill)
      (lispm-ui-svg-fill svg x y width height color)
    (svg-rectangle svg x y width height :fill color :stroke "none")))

(defun lispm-auth--svg-row (svg from to y color)
  "Draw a horizontal 1px row on SVG from FROM to TO at Y in COLOR."
  (if (fboundp 'lispm-ui-svg-row)
      (lispm-ui-svg-row svg from to y color)
    (when (<= from to)
      (svg-rectangle svg from y (1+ (- to from)) 1 :fill color :stroke "none"))))

(defun lispm-auth--svg-column (svg x from to color)
  "Draw a vertical 1px column on SVG at X from FROM to TO in COLOR."
  (if (fboundp 'lispm-ui-svg-column)
      (lispm-ui-svg-column svg x from to color)
    (when (<= from to)
      (svg-rectangle svg x from 1 (1+ (- to from)) :fill color :stroke "none"))))

(defun lispm-auth--window-measure-text (text &optional face)
  "Return the pixel width of TEXT rendered with optional FACE."
  (if (fboundp 'lispm-ui-text-width)
      (lispm-ui-text-width text face)
    (string-pixel-width (if face (propertize text 'face face) text))))

(defun lispm-auth--window-wrap-token (token width face)
  "Split an over-wide TOKEN into chunks fitting within WIDTH pixels in FACE."
  (let ((chunks nil)
        (cur ""))
    (dolist (ch (string-to-list token))
      (let ((next (concat cur (char-to-string ch))))
        (if (or (string-empty-p cur)
                (<= (lispm-auth--window-measure-text next face) width))
            (setq cur next)
          (push cur chunks)
          (setq cur (char-to-string ch)))))
    (unless (string-empty-p cur)
      (push cur chunks))
    (nreverse chunks)))

(defun lispm-auth--window-wrap-text (text width &optional face)
  "Wrap TEXT into lines fitting within WIDTH pixels using optional FACE.
Delegates to public `lispm-ui-alert-wrap' when available; otherwise wraps
by words and breaks over-wide CJK or unbroken tokens by character."
  (if (fboundp 'lispm-ui-alert-wrap)
      (lispm-ui-alert-wrap text width face)
    (let ((words (split-string (or text "") "[ \t\n]+" t)))
      (if (null words)
          (list "")
        (let ((lines nil)
              (current nil))
          (dolist (word words)
            (dolist (part (if (> (lispm-auth--window-measure-text word face) width)
                              (lispm-auth--window-wrap-token word width face)
                            (list word)))
              (if (null current)
                  (setq current part)
                (let ((candidate (concat current " " part)))
                  (if (<= (lispm-auth--window-measure-text candidate face) width)
                      (setq current candidate)
                    (push current lines)
                    (setq current part))))))
          (when current
            (push current lines))
          (nreverse lines))))))

(defun lispm-auth--window-fit (string width)
  "Return STRING shortened with an ellipsis to fit WIDTH pixels."
  (if (<= (string-pixel-width string) width)
      string
    (let ((n (length string))
          (ellipsis (propertize "…" 'face (get-text-property (max 0 (1- (length string)))
                                                             'face string))))
      (while (and (> n 1)
                  (> (string-pixel-width (concat (substring string 0 n) ellipsis)) width))
        (setq n (max 1 (min (1- n)
                            (floor (* n (/ (float width)
                                           (max 1 (string-pixel-width
                                                   (substring string 0 n))))))))))
      (concat (substring string 0 n) ellipsis))))

(defun lispm-auth--draw-window-frame (palette width height &optional active)
  "Return an SVG of a Platinum window frame WIDTH by HEIGHT pixels in PALETTE.
When ACTIVE is non-nil, draw active bevel highlights."
  (let* ((w width)
         (h height)
         (svg (svg-create w h))
         (grey (lambda (level) (lispm-auth--window-grey palette level)))
         (outline (if active (or (plist-get palette :outline) "#000000")
                    (funcall grey #x55)))
         (title (or (bound-and-true-p lispm-ui-title-bar-height) 21))
         (right (- w 2))
         (bottom (- h 2)))
    (cl-flet ((row (from to y color) (lispm-auth--svg-row svg from to y color))
              (column (x from to color) (lispm-auth--svg-column svg x from to color)))
      (column (1- w) 2 (1- h) (or (plist-get palette :outline) "#000000"))
      (row 2 (1- w) (1- h) (or (plist-get palette :outline) "#000000"))
      (lispm-auth--svg-fill svg 1 1 5 (- h 3) (funcall grey (if active #xCC #xDD)))
      (lispm-auth--svg-fill svg (- w 7) 1 5 (- h 3) (funcall grey (if active #xCC #xDD)))
      (lispm-auth--svg-fill svg 1 (- h 7) (- w 3) 5 (funcall grey (if active #xCC #xDD)))
      (if (not active)
          (progn
            (column 5 (1+ title) (- h 7) outline)
            (column (- w 7) (1+ title) (- h 7) outline)
            (row 5 (- w 7) (- h 7) outline)
            (row 1 5 title outline)
            (row (- w 7) (- w 3) title outline))
        (column 1 1 (- h 4) (funcall grey #xFF))
        (row 1 (- w 4) (- h 3) (funcall grey #x99))
        (column (- w 3) 2 (- h 3) (funcall grey #x99))
        (column 4 (1+ title) (- h 7) (funcall grey #x99))
        (column (- w 6) (1+ title) (- h 6) (funcall grey #xFF))
        (row 4 (- w 6) (- h 6) (funcall grey #xFF))
        (column 5 title (- h 7) outline)
        (column (- w 7) title (- h 7) outline)
        (row 5 (- w 7) (- h 7) outline)
        (row 1 5 1 (funcall grey #xFF))
        (row (- w 7) (- w 4) 1 (funcall grey #xFF))
        (row 2 5 (1- title) (funcall grey #x99))
        (row (- w 7) (- w 4) (1- title) (funcall grey #x99))
        (row 1 5 title outline)
        (row (- w 7) (- w 3) title outline))
      (row 0 right 0 outline)
      (row 0 right bottom outline)
      (column 0 0 bottom outline)
      (column right 0 bottom outline))
    svg))

(defun lispm-auth--window-title (page)
  "Return the title of the password window showing PAGE."
  (if (eq (plist-get page :operation) 'change)
      (lispm-auth-translate "Change Password")
    (pcase (plist-get page :stage)
      ((or 'new 'again) (lispm-auth-translate "Set a Password"))
      (_ (lispm-auth--page-app-name)))))

(defun lispm-auth--window-label (page)
  "Return the label of the field PAGE asks its password in."
  (pcase (plist-get page :stage)
    ('current (lispm-auth-translate "Current password:"))
    ('new (lispm-auth-translate "New password:"))
    ('again (lispm-auth-translate "Repeat password:"))
    (_ (lispm-auth-translate "Password:"))))

(defun lispm-auth--window-detail (page)
  "Return what PAGE says under its heading, before its field."
  (pcase (plist-get page :stage)
    ('new (lispm-auth-translate "Choose a password for LispM's secrets."))
    ('again (lispm-auth-translate "Enter the new password again."))
    (_ (lispm-auth-translate "Enter the password for LispM's secrets."))))

(defun lispm-auth--window-answer (page)
  "Return what PAGE says under its field: the message, or what Return does."
  (if-let* ((message (plist-get page :message)))
      (lispm-auth-translate message)
    (pcase (plist-get page :stage)
      ('new (lispm-auth-translate "It is asked for at each start, and cannot be recovered."))
      ('again (lispm-auth-translate "It is asked for at each start."))
      ('current (lispm-auth-translate "Return verifies the current password."))
      (_ (lispm-auth-translate "Return opens the store.")))))

(defun lispm-auth--window-lock (svg palette x y size)
  "Draw a padlock SIZE pixels square on SVG at X, Y, in PALETTE."
  (let* ((unit (/ size 32.0))
         (ink (or (plist-get palette :text) "#000000"))
         (metal (lispm-auth--window-grey palette #xC8))
         (lit (lispm-auth--window-grey palette #xFF)))
    (svg-circle svg (+ x (* unit 16)) (+ y (* unit 12)) (* unit 7)
                :fill "none" :stroke ink :stroke-width (* unit 2.5))
    (svg-rectangle svg (+ x (* unit 5)) (+ y (* unit 12))
                   (* unit 22) (* unit 16) :rx (* unit 2)
                   :fill metal :stroke ink :stroke-width (* unit 1.5))
    (lispm-auth--svg-fill svg (+ x (* unit 7)) (+ y (* unit 14))
                          (* unit 18) 1 lit)
    (svg-circle svg (+ x (* unit 16)) (+ y (* unit 18)) (* unit 2.2)
                :fill ink :stroke "none")
    (svg-rectangle svg (+ x (* unit 15.1)) (+ y (* unit 18))
                   (* unit 1.8) (* unit 5) :fill ink :stroke "none")))

(defun lispm-auth--window-field (svg palette page x y width height)
  "Draw PAGE's masked password field on SVG in PALETTE at X, Y (WIDTH by HEIGHT)."
  (svg-rectangle svg x y width height
                 :fill (or (plist-get palette :content) "#FFFFFF")
                 :stroke (or (plist-get palette :outline) "#000000")
                 :stroke-width 1)
  (let* ((password (or (plist-get page :password) ""))
         (padding 7)
         (step 9)
         (left (+ x padding))
         (centre (+ y (/ height 2)))
         (dots (min (length password) (max 1 (/ (- width (* 2 padding)) step)))))
    (dotimes (index dots)
      (svg-circle svg (+ left 4 (* index step)) centre 3
                  :fill (or (plist-get palette :text) "#000000")
                  :stroke "none"))
    (lispm-auth--svg-fill svg (+ left (* dots step)) (- centre 6) 1 12
                          (or (plist-get palette :outline) "#000000"))))

(defun lispm-auth--window-buttons (cx cw cy ch)
  "Return the Cancel and Confirm button bounds inside CX, CW, CY, CH."
  (let* ((cancel-label (lispm-auth-translate "Cancel"))
         (confirm-label (lispm-auth-translate "Confirm"))
         (cancel-w (max 80 (if (fboundp 'lispm-ui-push-button-width)
                               (lispm-ui-push-button-width cancel-label)
                             80)))
         (confirm-w (max 80 (if (fboundp 'lispm-ui-push-button-width)
                                (lispm-ui-push-button-width confirm-label)
                              80)))
         (right (- (+ cx cw) lispm-auth--window-margin))
         (confirm-x (- right confirm-w 10))
         (cancel-x (- confirm-x cancel-w 10))
         (button-y (- (+ cy ch) 30)))
    (list :y button-y
          :cancel (list cancel-x cancel-w cancel-label)
          :confirm (list confirm-x confirm-w confirm-label))))

(defun lispm-auth--window-svg-text (svg text x y height color &optional face)
  "Render TEXT on SVG at X, Y with HEIGHT and COLOR, using optional FACE."
  (if (fboundp 'lispm-ui-svg-content)
      (lispm-ui-svg-content svg text x y height color (or face 'default))
    (svg-text svg (substring-no-properties text)
              :x x :y (+ y (- height 4))
              :font-family (concat (lispm-auth--sans-serif-family)
                                   ", Helvetica, Arial, sans-serif")
              :font-size (max 11 (- height 4))
              :fill color)))

(defun lispm-auth--window-draw-title-bar (svg palette title cx y cw title-h text title-face)
  "Draw the window title bar for TITLE onto SVG at CX, Y (CW by TITLE-H).
Uses PALETTE, TEXT color, and TITLE-FACE."
  (if (and (fboundp 'lispm-ui-title-layout)
           (fboundp 'lispm-ui-draw-title-part)
           (fboundp 'lispm-ui-svg-embed))
      (let* ((tw (lispm-auth--window-measure-text title title-face))
             (bar (lispm-ui-title-layout cw tw '(nil nil nil))))
        (lispm-ui-svg-embed
         svg (lispm-ui-draw-title-part
              palette cw :active t :ridges (plist-get bar :ridges)
              :label (lispm-auth--window-fit title (plist-get bar :title))
              :label-x (plist-get bar :label-x))
         cx (1+ y) cw title-h))
    (lispm-auth--svg-fill svg cx (1+ y) cw title-h (lispm-auth--window-grey palette #xCC))
    (lispm-auth--window-svg-text svg title (+ cx (/ cw 3)) (1+ y) title-h text title-face)))

(defun lispm-auth--window-draw-body (svg palette page cx cy cw)
  "Draw PAGE's padlock, heading, prompt, field, and status message onto SVG.
Content area starts at CX, CY with width CW, colored by PALETTE."
  (let* ((margin lispm-auth--window-margin)
         (field-width (- cw (* 2 margin)))
         (text (or (plist-get palette :text) "#000000"))
         (muted (or (plist-get palette :muted) "#777777"))
         (title-face (if (facep 'lispm-ui-title) 'lispm-ui-title 'bold))
         (list-face (if (facep 'lispm-ui-list) 'lispm-ui-list 'default))
         (top (+ cy 42)))
    (lispm-auth--window-lock svg palette (+ cx margin) (+ cy 16) 32)
    (lispm-auth--window-svg-text
     svg (propertize (if (eq (plist-get page :operation) 'change)
                         (lispm-auth-translate "Change Password")
                       (lispm-auth-translate "Encrypted Secrets"))
                     'face '(:height 1.4))
     (+ cx 68) (+ cy 12) 26 text title-face)
    (dolist (line (lispm-auth--window-wrap-text
                   (lispm-auth--window-detail page) (- cw 88) list-face))
      (lispm-auth--window-svg-text svg line (+ cx 68) top 16 text list-face)
      (setq top (+ top 16)))
    (setq top (+ top 18))
    (lispm-auth--window-svg-text svg (lispm-auth--window-label page)
                                 (+ cx margin) top 16 text list-face)
    (setq top (+ top 20))
    (lispm-auth--window-field svg palette page (+ cx margin) top field-width 22)
    (setq top (+ top 32))
    (let ((color (if (plist-get page :message)
                     (or (plist-get palette :alert-dark) "#CE3131")
                   muted)))
      (dolist (line (lispm-auth--window-wrap-text
                     (lispm-auth--window-answer page) field-width list-face))
        (lispm-auth--window-svg-text svg line (+ cx margin) top 16 color list-face)
        (setq top (+ top 16))))))

(defun lispm-auth--window-draw-footer (svg palette page cx cy cw ch)
  "Draw PAGE's bottom rule, action buttons, and key hints onto SVG.
Content area is CX, CY, CW, CH, colored by PALETTE."
  (let* ((margin lispm-auth--window-margin)
         (field-width (- cw (* 2 margin)))
         (text (or (plist-get palette :text) "#000000"))
         (muted (or (plist-get palette :muted) "#777777"))
         (list-face (if (facep 'lispm-ui-list) 'lispm-ui-list 'default))
         (small-face (if (facep 'lispm-ui-small) 'lispm-ui-small 'default)))
    (lispm-auth--svg-fill svg (+ cx margin) (- (+ cy ch) 40) field-width 1
                          (lispm-auth--window-grey palette #xB4))
    (lispm-auth--svg-fill svg (+ cx margin) (- (+ cy ch) 39) field-width 1
                          (lispm-auth--window-grey palette #xFF))
    (pcase-let* ((buttons (lispm-auth--window-buttons cx cw cy ch))
                 (button-y (plist-get buttons :y))
                 (`(,cancel-x ,cancel-w ,cancel-label) (plist-get buttons :cancel))
                 (`(,confirm-x ,confirm-w ,confirm-label) (plist-get buttons :confirm))
                 (change (and (plist-get page :change)
                              (lispm-auth-translate "C-p changes the password")))
                 (reset (and (lispm-auth--page-resettable-p page)
                             (lispm-auth-translate "C-r resets the store"))))
      (if (fboundp 'lispm-ui-svg-push-button)
          (progn
            (lispm-ui-svg-push-button svg cancel-x button-y palette cancel-label cancel-w)
            (lispm-ui-svg-push-button svg confirm-x button-y palette confirm-label confirm-w))
        (svg-rectangle svg cancel-x button-y cancel-w 20 :rx 3 :fill "#DDDDDD" :stroke "#000000")
        (lispm-auth--window-svg-text svg cancel-label (+ cancel-x 14) (+ button-y 2) 16 text list-face)
        (svg-rectangle svg confirm-x button-y confirm-w 20 :rx 3 :fill "#DDDDDD" :stroke "#000000")
        (lispm-auth--window-svg-text svg confirm-label (+ confirm-x 14) (+ button-y 2) 16 text list-face))
      (cond
       ((and change reset)
        (lispm-auth--window-svg-text svg change (+ cx margin) (- button-y 5) 14 muted small-face)
        (lispm-auth--window-svg-text svg reset (+ cx margin) (+ button-y 9) 14 muted small-face))
       ((or change reset)
        (lispm-auth--window-svg-text svg (or change reset) (+ cx margin) button-y 16 muted small-face))))))

(defun lispm-auth--window-svg (width height page palette)
  "Return an SVG WIDTH by HEIGHT pixels of PAGE as a Platinum window in PALETTE."
  (require 'lispm-ui nil t)
  (let* ((w lispm-auth-window-width)
         (h lispm-auth-window-height)
         (x (max 0 (/ (- width w) 2)))
         (y (max 0 (/ (- height h) 2)))
         (svg (svg-create width height))
         (text (or (plist-get palette :text) "#000000"))
         (title-h (or (bound-and-true-p lispm-ui-title-bar-height) 21))
         (title-face (if (facep 'lispm-ui-title) 'lispm-ui-title 'bold))
         (title (propertize (lispm-auth--window-title page) 'face title-face)))
    (lispm-auth--svg-fill svg 0 0 width height
                          (if (or (> width w) (> height h))
                              (or (plist-get palette :desktop) "#6E6E6E")
                            (lispm-auth--window-grey palette #xDD)))
    (pcase-let* ((`(,left ,top ,right ,bottom) (lispm-auth--window-frame-margins))
                 (cx (+ x left))
                 (cy (+ y top title-h))
                 (cw (- w left right))
                 (ch (- h top bottom title-h)))
      (if (fboundp 'lispm-ui-svg-embed)
          (lispm-ui-svg-embed
           svg (lispm-auth--draw-window-frame palette w h t) x y w h)
        (lispm-auth--svg-fill svg x y w h (lispm-auth--window-grey palette #xDD)))
      (lispm-auth--window-draw-title-bar svg palette title cx y cw title-h text title-face)
      (lispm-auth--svg-fill svg cx cy cw ch (lispm-auth--window-grey palette #xDD))
      (lispm-auth--window-draw-body svg palette page cx cy cw)
      (lispm-auth--window-draw-footer svg palette page cx cy cw ch)
      svg)))

(defun lispm-auth--window-page-event (_page event)
  "Map a mouse EVENT on PAGE's buttons to an Auth action (`cancel' or `confirm')."
  (let* ((posn (or (event-end event) (event-start event)))
         (window (posn-window posn))
         (xy (posn-object-x-y posn)))
    (when (and (windowp window) (consp xy))
      (let* ((width (window-body-width window t))
             (height (window-body-height window t))
             (w lispm-auth-window-width)
             (h lispm-auth-window-height)
             (x (max 0 (/ (- width w) 2)))
             (y (max 0 (/ (- height h) 2)))
             (title-h (or (bound-and-true-p lispm-ui-title-bar-height) 21))
             (btn-h (or (bound-and-true-p lispm-ui-button-height) 20)))
        (pcase-let* ((`(,left ,top ,right ,bottom) (lispm-auth--window-frame-margins))
                     (cx (+ x left))
                     (cy (+ y top title-h))
                     (cw (- w left right))
                     (ch (- h top bottom title-h))
                     (buttons (lispm-auth--window-buttons cx cw cy ch))
                     (button-y (plist-get buttons :y))
                     (`(,cancel-x ,cancel-w ,_) (plist-get buttons :cancel))
                     (`(,confirm-x ,confirm-w ,_) (plist-get buttons :confirm)))
          (when (and (<= button-y (cdr xy))
                     (< (cdr xy) (+ button-y btn-h)))
            (cond ((and (<= cancel-x (car xy)) (< (car xy) (+ cancel-x cancel-w))) 'cancel)
                  ((and (<= confirm-x (car xy)) (< (car xy) (+ confirm-x confirm-w))) 'confirm))))))))

(defun lispm-auth--window-page-draw (page)
  "Draw PAGE as a 520x240 Platinum password window in its buffer."
  (setq-local left-fringe-width 0
              right-fringe-width 0
              left-margin-width 0
              right-margin-width 0
              vertical-scroll-bar nil
              horizontal-scroll-bar nil
              auto-hscroll-mode nil
              hscroll-margin 0
              scroll-margin 0
              fringe-indicator-alist nil)
  (let ((table (or buffer-display-table
                   (setq buffer-display-table (make-display-table)))))
    (set-display-table-slot table 'truncation (vector))
    (set-display-table-slot table 'wrap (vector)))
  (let* ((frame (plist-get page :frame))
         (window (get-buffer-window (current-buffer) t))
         (palette (lispm-auth--window-palette))
         (child-p (and (framep frame)
                       (or (frame-parent frame)
                           (lispm-auth--dialog-frame-p frame))))
         (bg (if child-p
                 (lispm-auth--window-grey palette #xDD)
               (or (plist-get palette :desktop) "#6E6E6E"))))
    (when (and (windowp window) (window-live-p window))
      (run-hook-with-args 'lispm-auth-window-sync-functions window)
      (set-window-scroll-bars window 0 nil 0 nil)
      (set-window-fringes window 0 0)
      (set-window-margins window 0 0))
    (let ((width (if window (window-body-width window t)
                   (if (framep frame) (frame-pixel-width frame) 520)))
          (height (if window (window-body-height window t)
                    (if (framep frame) (frame-pixel-height frame) 240))))
      (when (and (framep frame) (frame-live-p frame))
        (dolist (parameter `((background-color . ,bg)
                             (foreground-color . ,(or (plist-get palette :text) "#000000"))))
          (unless (equal (frame-parameter frame (car parameter)) (cdr parameter))
            (set-frame-parameter frame (car parameter) (cdr parameter))))
        (set-face-background 'fringe bg frame)
        (when (window-live-p (minibuffer-window frame))
          (set-window-fringes (minibuffer-window frame) 0 0)))
      (insert (propertize " " 'display
                          (svg-image (lispm-auth--window-svg width height page palette)
                                     :ascent 100 :scale 1)))
      (goto-char (point-min))
      (when (and (windowp window) (window-live-p window))
        (set-window-point window (point-min))
        (set-window-start window (point-min) t)
        (set-window-hscroll window 0)))))

;;;; Standalone dialog frame & unlock modes

(defvar lispm-auth--minibuffer-frame nil
  "Hidden minibuffer frame used by standalone Window Unlock dialog frames.")

(defun lispm-auth-dialog-minibuffer-window (&optional screen)
  "Return a hidden minibuffer window for a top-level Window Unlock dialog frame.
If `lispm-auth-minibuffer-frame-function' is set, delegate to it with SCREEN."
  (or (and (functionp lispm-auth-minibuffer-frame-function)
           (funcall lispm-auth-minibuffer-frame-function screen))
      (if (frame-live-p lispm-auth--minibuffer-frame)
          (minibuffer-window lispm-auth--minibuffer-frame)
        (let ((after-make-frame-functions nil)
              (before-make-frame-hook nil))
          (setq lispm-auth--minibuffer-frame
                (make-frame '((minibuffer . only)
                              (visibility . nil)
                              (undecorated . t)
                              (no-accept-focus . t)
                              (no-focus-on-map . t)
                              (no-other-frame . t)
                              (skip-taskbar . t)
                              (desktop-dont-save . t)
                              (menu-bar-lines . 0)
                              (tool-bar-lines . 0)
                              (tab-bar-lines . 0)
                              (width . 10)
                              (height . 1))))
          (minibuffer-window lispm-auth--minibuffer-frame)))))

(defalias 'lispm-auth--dialog-minibuffer-window #'lispm-auth-dialog-minibuffer-window)

(defun lispm-auth--window-dialog-parameters (parent screen width height screen-w screen-h)
  "Return frame parameters for a WIDTH by HEIGHT dialog on SCREEN.
PARENT is the parent frame or nil; SCREEN-W and SCREEN-H give centering bounds."
  (let ((palette (lispm-auth--window-palette)))
    `((parent-frame . ,parent)
      (lispm-auth-dialog . t)
      (z-group . ,(unless parent 'above))
      (minibuffer . ,(unless parent
                       (lispm-auth-dialog-minibuffer-window screen)))
      (undecorated . t)
      (visibility . nil)
      (no-accept-focus . nil)
      (left . ,(max 0 (/ (- screen-w width) 2)))
      (top . ,(max 0 (/ (- screen-h height) 2)))
      (width . (text-pixels . ,width))
      (height . (text-pixels . ,height))
      (background-color . ,(lispm-auth--window-grey palette #xDD))
      (foreground-color . ,(or (plist-get palette :text) "#000000"))
      (internal-border-width . 0)
      (child-frame-border-width . 0)
      (left-fringe . 0)
      (right-fringe . 0)
      (vertical-scroll-bars . nil)
      (horizontal-scroll-bars . nil)
      (menu-bar-lines . 0)
      (tool-bar-lines . 0)
      (tab-bar-lines . 0)
      (unsplittable . t)
      (no-other-frame . t)
      (no-special-glyphs . t)
      (line-spacing . 0)
      (cursor-type . nil)
      (desktop-dont-save . t)
      ,@lispm-auth-dialog-frame-parameters)))

(defun lispm-auth--call-in-window (function)
  "Call FUNCTION in a standalone 520x240 Window Unlock dialog frame."
  (lispm-auth--page-clear-echo)
  (let ((echo-keystrokes 0)
        (inhibit-message t)
        (lispm-auth-page-windowed t))
    (lispm-auth--call-in-window-1 function)))

(defun lispm-auth--call-in-window-1 (function)
  "Open a 520x240 dialog frame on a graphical display and call FUNCTION in it."
  (if (or noninteractive
          (not (display-graphic-p))
          (lispm-auth--terminal-mode-p)
          (memq lispm-auth-password-function
                '(read-passwd lispm-auth--default-password-reader))
          (and (boundp 'lispm-auth--page-show-function)
               (not (eq lispm-auth--page-show-function #'lispm-auth--page-show)))
          (lispm-auth--dialog-frame-p (selected-frame)))
      (funcall function)
    (require 'lispm-ui nil t)
    (let* ((previous (selected-frame))
           (screen (lispm-auth--screen-frame previous))
           (hidden-p (lispm-auth-started-hidden-p))
           (parent (and (not hidden-p)
                        (or (not (framep screen))
                            (and (frame-live-p screen)
                                 (frame-visible-p screen)
                                 (not (lispm-auth--windowed-frame-p screen))))
                        screen))
           (screen-w (if parent (frame-pixel-width screen) (display-pixel-width)))
           (screen-h (if parent (frame-pixel-height screen) (display-pixel-height)))
           (width (min lispm-auth-window-width screen-w))
           (height (min lispm-auth-window-height screen-h))
           (after-make-frame-functions nil)
           (before-make-frame-hook nil)
           (frame (make-frame (lispm-auth--window-dialog-parameters
                               parent screen width height screen-w screen-h))))
      (unwind-protect
          (progn
            (let ((window (frame-root-window frame)))
              (when (window-live-p window)
                (set-window-fringes window 0 0)
                (set-window-margins window 0 0)))
            (if (fboundp 'lispm-ui-popup-set-size)
                (lispm-ui-popup-set-size frame width height)
              (let ((frame-resize-pixelwise t))
                (set-frame-size frame width height t)))
            (make-frame-visible frame)
            (when (and (not parent) hidden-p (framep screen)
                       (frame-live-p screen) (frame-visible-p screen))
              (lispm-auth--safe-frame-visibility screen nil))
            (raise-frame frame)
            (select-frame-set-input-focus frame)
            (with-selected-frame frame (funcall function)))
        (when (frame-live-p frame)
          (condition-case nil
              (set-frame-position frame -10000 -10000)
            (error nil))
          (lispm-auth--safe-frame-visibility frame nil)
          (delete-frame frame t))
        (when (and (not parent) hidden-p (framep screen)
                   (frame-live-p screen) (frame-visible-p screen))
          (lispm-auth--safe-frame-visibility screen nil))
        (when (frame-live-p previous)
          (if (and (not hidden-p)
                   (or (not (framep previous)) (frame-visible-p previous)))
              (select-frame-set-input-focus previous)
            (select-frame previous 'norecord)))))))

(defun lispm-auth-unlock-window ()
  "Open the store using the windowed unlock dialog (for a solo application).
Return non-nil when the store is open, nil when the user gave no password."
  (interactive)
  (lispm-auth--check-store-format)
  (lispm-auth--lock-if-stale)
  (if (not (lispm-auth-locked-p))
      (progn (lispm-auth--touch) t)
    (let ((lispm-auth-page-windowed t))
      (if (and (not noninteractive)
               (display-graphic-p)
               (not (lispm-auth--terminal-mode-p))
               (or (not (boundp 'lispm-auth--page-show-function))
                   (eq lispm-auth--page-show-function #'lispm-auth--page-show)))
          (lispm-auth--call-in-window #'lispm-auth-unlock)
        (lispm-auth-unlock)))))

(defun lispm-auth--frame-depth-under (frame ancestor)
  "Return positive parent-chain depth of live FRAME under ANCESTOR, or nil."
  (when (and frame
             (frame-live-p frame)
             (not (eq frame ancestor)))
    (let ((parent (frame-parent frame))
          (seen (list frame))
          (depth 1))
      (while (and parent
                  (frame-live-p parent)
                  (not (eq parent ancestor))
                  (not (memq parent seen)))
        (push parent seen)
        (setq parent (frame-parent parent)
              depth (1+ depth)))
      (and (eq parent ancestor) depth))))

(defun lispm-auth--visible-descendant-frames (screen)
  "Return visible live frames whose `frame-parent' chain leads to SCREEN.
Frames are ordered outermost-first so parents become visible before nested
child frames on restore."
  (mapcar #'cdr
          (seq-sort-by #'car #'<
                       (seq-keep (lambda (f)
                                   (when-let* (((frame-live-p f))
                                               ((eq (frame-visible-p f) t))
                                               (depth (lispm-auth--frame-depth-under
                                                       f screen)))
                                     (cons depth f)))
                                 (frame-list)))))

(defun lispm-auth-unlock-fullscreen ()
  "Open the store using the full-screen unlock page (for the desktop).
Return non-nil when the store is open, nil when the user gave no password."
  (interactive)
  (lispm-auth--check-store-format)
  (lispm-auth--lock-if-stale)
  (if (not (lispm-auth-locked-p))
      (progn (lispm-auth--touch) t)
    (let* ((lispm-auth-page-windowed nil)
           (lispm-auth-force-fullscreen t)
           (screen (lispm-auth--screen-frame))
           (use-screen (and (framep screen)
                            (frame-live-p screen)
                            (frame-visible-p screen)))
           (children (and use-screen
                          (lispm-auth--visible-descendant-frames screen))))
      (if use-screen
          (unwind-protect
              (progn
                (dolist (child (reverse children))
                  (lispm-auth--safe-frame-visibility child nil))
                (with-selected-frame screen
                  (lispm-auth-unlock)))
            (dolist (child children)
              (lispm-auth--safe-frame-visibility child t)))
        (lispm-auth-unlock)))))

(unless (featurep 'lispm-auth-window)
  (unless lispm-auth-unlock-window-function
    (setq lispm-auth-unlock-window-function #'lispm-auth-unlock-window))
  (unless lispm-auth-unlock-fullscreen-function
    (setq lispm-auth-unlock-fullscreen-function #'lispm-auth-unlock-fullscreen)))

(provide 'lispm-auth-window)
;;; lispm-auth-window.el ends here
